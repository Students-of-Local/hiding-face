"""Content-addressed local model store and atomic verified assembly.

Stores immutable SHA-256 chunks, signed Merkle manifests, and safely assembled
local model files ready for llama.cpp, Ollama, or Local Studio.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from hidingface._io import atomic_write_bytes, atomic_write_text
from hidingface.attestation import RevocationList
from hidingface.crypto import (
    DEFAULT_HASH_ALG,
    DEFAULT_SIG_ALG,
    KeyPair,
    UnsupportedAlgorithmError,
    compute_merkle_root,
    new_hasher,
    sha256_hex,
    sign_payload,
    verify_payload,
)
from hidingface.policy import PolicyRulepack
from hidingface.scanner import scan_artifact_deep
from hidingface.security import (
    SecurityError,
    inspect_weight_file_safety,
    safe_resolve_under,
    sanitize_relative_path,
    validate_digest_hex,
    validate_model_id,
    validate_sha256,
)
from hidingface.types import ChunkRef, FileEntry, ModelManifest, ModelMetadata

DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB chunks for fast parallel P2P verification


def default_data_dir() -> Path:
    env = os.environ.get("HIDINGFACE_HOME")
    if env:
        return Path(env).expanduser()
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".cache")
    return base / "hiding-face"


class ModelStore:
    """Content-addressed chunk store, manifest registry, and verified model cache."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = (root or default_data_dir()).expanduser().resolve()
        self.chunks_dir = self.root / "chunks"
        self.manifests_dir = self.root / "manifests"
        self.models_dir = self.root / "models"
        self.state_dir = self.root / "state"
        for d in (self.chunks_dir, self.manifests_dir, self.models_dir, self.state_dir):
            d.mkdir(parents=True, exist_ok=True)

    def chunk_path(self, sha256: str) -> Path:
        digest = validate_sha256(sha256)
        return self.chunks_dir / digest[:2] / digest

    def has_chunk(self, sha256: str) -> bool:
        p = self.chunk_path(sha256)
        return p.is_file()

    def put_chunk(self, data: bytes, expected_sha256: str | None = None) -> str:
        actual = sha256_hex(data)
        if expected_sha256 is not None:
            want = validate_sha256(expected_sha256)
            if actual != want:
                raise SecurityError(
                    f"Chunk integrity failure: expected SHA-256 {want[:12]}..., got {actual[:12]}..."
                )
        dest = self.chunk_path(actual)
        if dest.is_file():
            return actual
        atomic_write_bytes(dest, data)
        return actual

    def get_chunk(self, sha256: str) -> bytes:
        digest = validate_sha256(sha256)
        p = self.chunk_path(digest)
        if not p.is_file():
            raise FileNotFoundError(f"Chunk {digest} not found in local store.")
        data = p.read_bytes()
        if sha256_hex(data) != digest:
            raise SecurityError(f"Stored chunk {digest[:12]}... failed integrity check.")
        return data

    def manifest_path(self, merkle_root: str) -> Path:
        root_hex = validate_digest_hex(merkle_root)
        return self.manifests_dir / f"{root_hex}.hfm.json"

    def save_manifest(self, manifest: ModelManifest) -> Path:
        validate_model_id(manifest.metadata.model_id)
        for entry in manifest.files:
            sanitize_relative_path(entry.path)
        dest = self.manifest_path(manifest.merkle_root)
        atomic_write_text(dest, json.dumps(manifest.to_dict(), indent=2, sort_keys=True) + "\n")
        return dest

    def get_manifest(self, ref: str) -> ModelManifest:
        """Load manifest by exact Merkle root (256-bit or 512-bit) or by model_id."""
        cleaned = ref.strip()
        if len(cleaned) in (64, 128):
            try:
                p = self.manifest_path(cleaned)
                if p.is_file():
                    return ModelManifest.from_dict(json.loads(p.read_text(encoding="utf-8")))
            except SecurityError:
                pass
        matches = [m for m in self.list_manifests() if m.metadata.model_id == cleaned]
        if not matches:
            raise FileNotFoundError(f"Model manifest '{ref}' not found in local store.")
        matches.sort(key=lambda m: m.created_at, reverse=True)
        return matches[0]

    def list_manifests(self) -> list[ModelManifest]:
        manifests: list[ModelManifest] = []
        for p in sorted(self.manifests_dir.glob("*.hfm.json")):
            manifests.append(ModelManifest.from_dict(json.loads(p.read_text(encoding="utf-8"))))
        manifests.sort(key=lambda m: (m.metadata.model_id, -m.created_at))
        return manifests

    def pack_model(
        self,
        source_path: Path,
        metadata: ModelMetadata,
        policy: PolicyRulepack | None = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        signing_key: KeyPair | None = None,
        allow_unsafe_formats: bool = False,
        hash_alg: str = DEFAULT_HASH_ALG,
    ) -> ModelManifest:
        """Chunk, verify, content-address, and build a Merkle manifest for a file or directory."""
        validate_model_id(metadata.model_id)
        normalized_hash_alg = hash_alg.strip().lower()
        new_hasher(normalized_hash_alg)
        if chunk_size < 1024 or chunk_size > 64 * 1024 * 1024:
            raise ValueError("chunk_size must be between 1 KiB and 64 MiB.")

        src = source_path.expanduser().resolve()
        if not src.exists():
            raise FileNotFoundError(f"Model source path '{source_path}' does not exist.")

        if src.is_file():
            file_pairs = [(src.name, src)]
        else:
            file_pairs = []
            for item in sorted(src.rglob("*")):
                if item.is_dir():
                    continue
                rel = item.relative_to(src).as_posix()
                file_pairs.append((rel, item))

        if not file_pairs:
            raise ValueError(f"Source directory '{source_path}' contains no files to pack.")

        allowed_ext = policy.allowed_weight_extensions if policy else None
        blocked_ext = policy.blocked_weight_extensions if policy else None

        entries: list[FileEntry] = []
        all_chunk_hashes: list[str] = []

        for rel_raw, abs_file in file_pairs:
            rel_path = sanitize_relative_path(rel_raw)
            if allowed_ext is not None and blocked_ext is not None:
                is_safe, reason = inspect_weight_file_safety(abs_file, allowed_ext, blocked_ext)
            else:
                is_safe, reason = inspect_weight_file_safety(abs_file)
            if is_safe:
                deep_report = scan_artifact_deep(abs_file)
                if not deep_report.safe:
                    is_safe = False
                    reason = "; ".join(deep_report.findings)
            if not is_safe and not allow_unsafe_formats:
                raise SecurityError(f"Refusing to pack '{rel_path}': {reason}")

            chunks: list[ChunkRef] = []
            file_hasher = hashlib.sha256()
            idx = 0
            total_size = 0
            workers = max(1, min(8, os.cpu_count() or 4))
            batch_limit = workers * 2
            with abs_file.open("rb") as fh, ThreadPoolExecutor(max_workers=workers) as pool:
                while True:
                    batch: list[bytes] = []
                    for _ in range(batch_limit):
                        buf = fh.read(chunk_size)
                        if not buf:
                            break
                        batch.append(buf)
                    if not batch:
                        break
                    if len(batch) == 1:
                        digests = [self.put_chunk(batch[0])]
                    else:
                        digests = list(pool.map(self.put_chunk, batch))
                    for buf, digest in zip(batch, digests):
                        chunks.append(ChunkRef(index=idx, sha256=digest, size=len(buf)))
                        all_chunk_hashes.append(digest)
                        file_hasher.update(buf)
                        total_size += len(buf)
                        idx += 1

            file_sha = file_hasher.hexdigest()
            entries.append(
                FileEntry(
                    path=rel_path,
                    size=total_size,
                    sha256=file_sha,
                    chunks=tuple(chunks),
                    format_safe=is_safe,
                )
            )

        merkle_root = compute_merkle_root(all_chunk_hashes, hash_alg=normalized_hash_alg)
        pub_key = signing_key.public_key_b64 if signing_key else ""
        sig_alg = signing_key.sig_alg if signing_key else DEFAULT_SIG_ALG
        meta = ModelMetadata(
            model_id=metadata.model_id,
            version=metadata.version,
            license=metadata.license,
            origin_country=metadata.origin_country.upper(),
            parameters_billions=metadata.parameters_billions,
            training_flops_exponent=metadata.training_flops_exponent,
            categories=metadata.categories,
            description=metadata.description,
            publisher_fingerprint=signing_key.fingerprint if signing_key else metadata.publisher_fingerprint,
        )

        unsigned = ModelManifest(
            schema_version="1.0",
            metadata=meta,
            chunk_size=chunk_size,
            merkle_root=merkle_root,
            files=tuple(entries),
            created_at=int(time.time()),
            publisher_public_key=pub_key,
            signature="",
            hash_alg=normalized_hash_alg,
            sig_alg=sig_alg,
        )
        sig = (
            sign_payload(unsigned.signable_payload(), signing_key.private_key_b64, sig_alg=sig_alg)
            if signing_key
            else ""
        )
        manifest = ModelManifest(
            schema_version=unsigned.schema_version,
            metadata=unsigned.metadata,
            chunk_size=unsigned.chunk_size,
            merkle_root=unsigned.merkle_root,
            files=unsigned.files,
            created_at=unsigned.created_at,
            publisher_public_key=unsigned.publisher_public_key,
            signature=sig,
            hash_alg=unsigned.hash_alg,
            sig_alg=unsigned.sig_alg,
        )
        self.save_manifest(manifest)
        return manifest

    def verify_manifest(
        self,
        manifest: ModelManifest,
        check_chunks_present: bool = True,
        revocations: RevocationList | None = None,
    ) -> tuple[bool, list[str]]:
        """Verify manifest paths, publisher revocation, signature, Merkle root, and local chunks."""
        errors: list[str] = []

        try:
            validate_model_id(manifest.metadata.model_id)
        except SecurityError as exc:
            errors.append(str(exc))

        if revocations is not None and manifest.publisher_public_key:
            if revocations.is_publisher_revoked(manifest.publisher_public_key):
                errors.append("Manifest publisher public key has been revoked.")

        if manifest.publisher_public_key or manifest.signature:
            try:
                sig_ok = verify_payload(
                    manifest.signable_payload(),
                    manifest.signature,
                    manifest.publisher_public_key,
                    sig_alg=manifest.sig_alg,
                )
                if not sig_ok:
                    errors.append(f"Manifest '{manifest.sig_alg}' publisher signature verification failed.")
            except UnsupportedAlgorithmError as exc:
                errors.append(str(exc))

        all_chunk_hashes: list[str] = []
        chunks_to_verify: list[ChunkRef] = []
        for entry in manifest.files:
            try:
                sanitize_relative_path(entry.path)
            except SecurityError as exc:
                errors.append(str(exc))
                continue
            for chunk in entry.chunks:
                all_chunk_hashes.append(chunk.sha256)
                if check_chunks_present:
                    chunks_to_verify.append(chunk)

        if check_chunks_present and chunks_to_verify:
            def _verify_one(c: ChunkRef) -> str | None:
                try:
                    raw = self.get_chunk(c.sha256)
                    if len(raw) != c.size:
                        return f"Chunk {c.sha256[:12]} size mismatch: expected {c.size}, got {len(raw)}."
                    return None
                except (FileNotFoundError, SecurityError) as exc:
                    return str(exc)

            if len(chunks_to_verify) >= 4:
                workers = max(1, min(8, os.cpu_count() or 4))
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    for err in pool.map(_verify_one, chunks_to_verify):
                        if err is not None:
                            errors.append(err)
            else:
                for c in chunks_to_verify:
                    err = _verify_one(c)
                    if err is not None:
                        errors.append(err)

        try:
            computed_root = compute_merkle_root(all_chunk_hashes, hash_alg=manifest.hash_alg)
            if computed_root != manifest.merkle_root:
                errors.append(
                    f"Merkle root mismatch: manifest claims {manifest.merkle_root[:12]}..., computed {computed_root[:12]}...."
                )
        except UnsupportedAlgorithmError as exc:
            errors.append(str(exc))

        return (len(errors) == 0), errors

    def model_output_dir(self, model_id: str) -> Path:
        clean_id = validate_model_id(model_id)
        return safe_resolve_under(self.models_dir, clean_id)

    def assemble_model(self, manifest: ModelManifest, output_dir: Path | None = None) -> Path:
        """Assemble all verified chunks into output_dir with path-traversal protection."""
        ok, errors = self.verify_manifest(manifest, check_chunks_present=True)
        if not ok:
            raise SecurityError("Cannot assemble unverified model: " + "; ".join(errors))

        target_root = (output_dir.expanduser().resolve() if output_dir else self.model_output_dir(manifest.metadata.model_id))
        target_root.mkdir(parents=True, exist_ok=True)

        for entry in manifest.files:
            dest = safe_resolve_under(target_root, entry.path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(f".{dest.name}.{os.getpid()}.tmp")
            file_hasher = hashlib.sha256()
            with tmp.open("wb") as fh:
                for chunk in entry.chunks:
                    data = self.get_chunk(chunk.sha256)
                    fh.write(data)
                    file_hasher.update(data)
            if file_hasher.hexdigest() != entry.sha256:
                tmp.unlink(missing_ok=True)
                raise SecurityError(f"Assembled file '{entry.path}' failed full SHA-256 verification.")
            tmp.replace(dest)

        return target_root
