"""Decentralized Private End-to-End Encrypted CI Mesh & P2P VCS Sync.

Eliminates every centralized CI and Git host dependency while keeping source
code, patches, test logs, and submitter identity completely private:

1. **Private Blind E2EE CI (`PrivateCIVerifier` + `PrivateCIMeshClient`):**
   - Submitters encrypt candidate commits & files to each independent CI
     verifier's Hybrid Post-Quantum KEM key (`x25519+ml-kem-768` + `AES-256-GCM`),
     optionally routed over Tor/I2P SOCKS5 (`proxy_url`).
   - Verifiers check their `OperatorSchedulePolicy` (`ci_verify` role), decrypt
     into an ephemeral temporary workspace, run the unbypassable malware gate,
     non-vacuous test AST gate, fresh CSPRNG amorphous fuzzing, and test suites,
     sign a Hybrid PQ `CIAttestation`, seal the result back to the submitter's
     one-time ephemeral reply KEM key, and immediately wipe the workspace
     (zero source retention, zero PII logging).
   - Clients fan out encrypted jobs in parallel to M peers, verify K-of-M
     independent signed attestations, and atomically merge into `HidingFaceVCS`.

2. **GitHub-Independent P2P VCS Sync (`sync_vcs_from_peers`):**
   - Any node can bootstrap or sync the full Hiding Face codebase directly from
     P2P peers (`/v1/vcs/head`, `/v1/vcs/commits/<hash>`, `/v1/vcs/blobs/<digest>`),
     re-verifying every blob hash, M-of-N maintainer quorum, K-of-M decentralized
     CI attestations, and the founder-proof malware gate locally.
"""

from __future__ import annotations

import asyncio
import base64
import json
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from hidingface._io import decode_chunked_body
from hidingface.ci import UltrafastCIRunner
from hidingface.compute import OperatorSchedulePolicy
from hidingface.crypto import KeyPair, hash_hex, verify_payload
from hidingface.e2ee import (
    EncryptedEnvelope,
    EncryptionError,
    HybridKemKeyPair,
    open_json,
    seal_json,
)
from hidingface.security import (
    SecurityError,
    sanitize_relative_path,
    validate_digest_hex,
    validate_peer_url,
)

MAX_HTTP_HEADER_BYTES = 32 * 1024
MAX_HTTP_BODY_BYTES = 68 * 1024 * 1024
from hidingface.vcs import (
    GENESIS_PARENT,
    CIAttestation,
    GovernanceState,
    HidingFaceVCS,
    VcsCommit,
    VcsError,
    audit_test_tree_non_vacuous,
    compute_tree_root,
    scan_source_tree_for_malware,
)

CI_JOB_AAD = b"hidingface:ci:job:v1"
CI_RESULT_AAD = b"hidingface:ci:result:v1"
DEFAULT_MAX_CI_FILES = 256
DEFAULT_MAX_CI_BYTES = 8 * 1024 * 1024  # 8 MiB per remote blind CI bundle


class CIMeshError(ValueError):
    """Raised fail-closed on private decentralized CI mesh or P2P VCS sync errors."""


class CINodePausedError(CIMeshError):
    """Raised when an operator schedule pauses `ci_verify` on this verifier node."""


async def _http_request(
    method: str,
    peer_url: str,
    path: str,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    proxy_url: str | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], bytes]:
    """Minimal async HTTP/1.1 client supporting Tor/I2P SOCKS5h (`proxy_url`)."""
    from hidingface.swarm import _open_connection_with_optional_socks5

    clean_base = validate_peer_url(peer_url)
    parsed = urlparse(clean_base)
    use_tls = parsed.scheme == "https"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if use_tls else 80)
    full_path = f"{parsed.path}{path}"

    reader, writer = await _open_connection_with_optional_socks5(
        host, port, use_tls=use_tls, proxy_url=proxy_url, timeout=timeout
    )
    try:
        req_headers = {
            "Host": parsed.netloc,
            "Connection": "close",
            "User-Agent": "HidingFace/1",
        }
        if body:
            req_headers["Content-Type"] = "application/json"
            req_headers["Content-Length"] = str(len(body))
        if headers:
            req_headers.update(headers)
        lines = [f"{method.upper()} {full_path} HTTP/1.1"] + [f"{k}: {v}" for k, v in req_headers.items()] + ["", ""]
        writer.write("\r\n".join(lines).encode("ascii") + body)
        await writer.drain()

        raw_headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        if len(raw_headers) > MAX_HTTP_HEADER_BYTES:
            raise CIMeshError("Peer response headers exceeded safety limit.")
        header_lines = raw_headers[:-4].decode("iso-8859-1").split("\r\n")
        status_parts = header_lines[0].split(" ", 2)
        if len(status_parts) < 2:
            raise CIMeshError("Malformed HTTP status line from peer.")
        status_code = int(status_parts[1])
        resp_headers: dict[str, str] = {}
        for line in header_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()

        content_len = resp_headers.get("content-length")
        if content_len is not None:
            length = int(content_len)
            if length > MAX_HTTP_BODY_BYTES:
                raise CIMeshError("Peer response body exceeds safety cap.")
            resp_body = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
        else:
            raw_body = await asyncio.wait_for(reader.read(MAX_HTTP_BODY_BYTES + 1), timeout=timeout)
            if len(raw_body) > MAX_HTTP_BODY_BYTES:
                raise CIMeshError("Peer response body exceeds safety cap.")
            if "chunked" in resp_headers.get("transfer-encoding", "").lower():
                resp_body = decode_chunked_body(raw_body, MAX_HTTP_BODY_BYTES)
            else:
                resp_body = raw_body
        return status_code, resp_headers, resp_body
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


class PrivateCIVerifier:
    """Stateless, zero-retention, E2EE decentralized CI verifier engine.

    Decrypts candidate commit bundles strictly inside an ephemeral temporary
    directory, runs the unbypassable malware gate + non-vacuous test audit +
    fresh CSPRNG amorphous fuzzing + deterministic checks, emits a Hybrid PQ
    signed `CIAttestation` sealed back to the caller's ephemeral reply KEM key,
    and wipes the workspace immediately on completion.
    """

    def __init__(
        self,
        verifier_id: str,
        signing_key: KeyPair,
        kem_keypair: HybridKemKeyPair | None = None,
        schedule_path: Path | None = None,
        max_files: int = DEFAULT_MAX_CI_FILES,
        max_total_bytes: int = DEFAULT_MAX_CI_BYTES,
    ) -> None:
        self.verifier_id = verifier_id.strip()
        if not self.verifier_id:
            raise CIMeshError("verifier_id must not be empty.")
        self.signing_key = signing_key
        self.kem_keypair = kem_keypair or HybridKemKeyPair.generate()
        self.schedule_path = schedule_path
        self.max_files = max(1, int(max_files))
        self.max_total_bytes = max(1024, int(max_total_bytes))
        self.stats = {
            "jobs_processed": 0,
            "jobs_passed": 0,
            "jobs_rejected": 0,
            "paused_denials": 0,
        }

    def public_info(self) -> dict[str, Any]:
        return {
            "verifier_id": self.verifier_id,
            "signing_public_key_b64": self.signing_key.public_key_b64,
            "sig_alg": self.signing_key.sig_alg,
            "kem_public_key_b64": self.kem_keypair.public_key_b64,
            "kem_alg": self.kem_keypair.kem_alg,
            "kem_fingerprint": self.kem_keypair.fingerprint,
            "e2ee_required": True,
            "zero_retention": True,
            "zero_pii_logging": True,
        }

    def process_encrypted_job(self, envelope_dict: dict[str, Any]) -> dict[str, Any]:
        """Decrypt, verify in an ephemeral sandbox, sign attestation, and seal reply."""
        if self.schedule_path is not None:
            sched = OperatorSchedulePolicy.load(self.schedule_path)
            ok, reason = sched.is_role_active("ci_verify")
            if not ok:
                self.stats["paused_denials"] += 1
                raise CINodePausedError(reason)

        env = EncryptedEnvelope.from_dict(envelope_dict)
        job = open_json(env, self.kem_keypair, expected_aad=CI_JOB_AAD)

        reply_pub = str(job.get("reply_kem_public_key_b64", "")).strip()
        reply_alg = str(job.get("reply_kem_alg", "")).strip().lower()
        if not reply_pub or not reply_alg:
            raise EncryptionError("Encrypted CI job must include an ephemeral reply_kem_public_key_b64 and reply_kem_alg.")

        commit_hash = validate_digest_hex(str(job["commit_hash"]))
        expected_tree_root = validate_digest_hex(str(job["tree_root"]))
        hash_alg = str(job.get("hash_alg", "sha256")).strip().lower()
        baseline_tests = max(0, int(job.get("baseline_tests_count", 0)))
        amorphous_iters = max(1, min(64, int(job.get("amorphous_iterations", 6))))
        run_python = bool(job.get("run_python_tests", False))
        run_rust = bool(job.get("run_rust_tests", False))

        raw_files = job.get("files_b64", {})
        if not isinstance(raw_files, dict) or not raw_files:
            raise CIMeshError("Encrypted CI job must include non-empty 'files_b64'.")
        if len(raw_files) > self.max_files:
            raise CIMeshError(f"CI job file count {len(raw_files)} exceeds limit {self.max_files}.")

        files: dict[str, bytes] = {}
        total_bytes = 0
        for raw_path, b64_content in raw_files.items():
            rel = sanitize_relative_path(str(raw_path))
            content = base64.b64decode(str(b64_content))
            total_bytes += len(content)
            if total_bytes > self.max_total_bytes:
                raise CIMeshError(f"CI job payload exceeds limit {self.max_total_bytes} bytes.")
            files[rel] = content

        actual_tree_root = compute_tree_root(files, hash_alg=hash_alg)
        if actual_tree_root != expected_tree_root:
            raise CIMeshError("Decrypted CI bundle tree_root mismatch (tampered or inconsistent bundle).")

        self.stats["jobs_processed"] += 1
        t0 = time.perf_counter()

        # Execute inside a strictly ephemeral temporary directory wiped immediately on exit
        with tempfile.TemporaryDirectory(prefix="hidf-ci-ephemeral-") as tmp_str:
            tmp_root = Path(tmp_str).resolve()
            for rel, content in files.items():
                dest = (tmp_root / rel).resolve()
                if not dest.is_relative_to(tmp_root):
                    raise SecurityError(f"Path escape blocked for '{rel}'.")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(content)

            # Explicit Stage 0 checks on the exact submitted tree (fail-fast)
            non_test_files = {k: v for k, v in files.items() if not k.startswith("tests/")}
            mal_ok, mal_findings = scan_source_tree_for_malware(non_test_files) if non_test_files else (True, ())
            nv_ok, real_asserts, nv_findings = audit_test_tree_non_vacuous(files)

            if not mal_ok or not nv_ok:
                self.stats["jobs_rejected"] += 1
                result_payload = {
                    "verifier_id": self.verifier_id,
                    "commit_hash": commit_hash,
                    "tree_root": expected_tree_root,
                    "passed": False,
                    "zero_retention": True,
                    "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                    "checks": [
                        {
                            "name": "malware_gate",
                            "passed": mal_ok,
                            "summary": "passed" if mal_ok else "; ".join(mal_findings[:3]),
                        },
                        {
                            "name": "non_vacuous_tests",
                            "passed": nv_ok,
                            "summary": f"{real_asserts} assertions" if nv_ok else "; ".join(nv_findings[:3]),
                        },
                    ],
                    "attestation": None,
                }
            else:
                runner = UltrafastCIRunner(tmp_root, cache_dir=tmp_root / ".hf_ephemeral_cas")
                report = runner.run(
                    amorphous_iterations=amorphous_iters,
                    include_python_tests=run_python,
                    include_rust_tests=run_rust,
                    commit_hash=commit_hash,
                    verifier_id=self.verifier_id,
                    verifier_key=self.signing_key,
                    baseline_tests_count=baseline_tests,
                )
                if report.passed and report.attestation is not None:
                    self.stats["jobs_passed"] += 1
                else:
                    self.stats["jobs_rejected"] += 1
                result_payload = {
                    "verifier_id": self.verifier_id,
                    "commit_hash": commit_hash,
                    "tree_root": expected_tree_root,
                    "passed": report.passed,
                    "zero_retention": True,
                    "duration_ms": round(report.total_duration_ms, 2),
                    "tests_count": report.tests_count,
                    "checks": [c.to_dict() for c in report.checks],
                    "attestation": report.attestation.to_dict() if report.attestation else None,
                }

        reply_env = seal_json(
            result_payload,
            recipient_public_key_b64=reply_pub,
            recipient_kem_alg=reply_alg,
            aad=CI_RESULT_AAD,
        )
        return {
            "encrypted": True,
            "verifier_id": self.verifier_id,
            "zero_retention": True,
            "envelope": reply_env.to_dict(),
        }


@dataclass(frozen=True)
class RemoteCIVerificationResult:
    peer_url: str
    verifier_id: str
    passed: bool
    duration_ms: float
    attestation: CIAttestation | None
    checks: tuple[dict[str, Any], ...]
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "peer_url": self.peer_url,
            "verifier_id": self.verifier_id,
            "passed": self.passed,
            "duration_ms": round(self.duration_ms, 2),
            "attestation": self.attestation.to_dict() if self.attestation else None,
            "checks": list(self.checks),
            "error": self.error,
        }


@dataclass(frozen=True)
class DecentralizedMeshMergeResult:
    merged: bool
    new_head: str
    valid_attestations: int
    required_ci_quorum: int
    peer_results: tuple[RemoteCIVerificationResult, ...]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "merged": self.merged,
            "new_head": self.new_head,
            "valid_attestations": self.valid_attestations,
            "required_ci_quorum": self.required_ci_quorum,
            "peer_results": [r.to_dict() for r in self.peer_results],
            "reason": self.reason,
        }


class PrivateCIMeshClient:
    """Async client for E2EE decentralized CI quorum collection & P2P VCS sync."""

    def __init__(self, proxy_url: str | None = None, timeout: float = 30.0) -> None:
        self.proxy_url = proxy_url
        self.timeout = timeout

    async def fetch_verifier_info(self, peer_url: str) -> dict[str, Any]:
        status, _, body = await _http_request(
            "GET", peer_url, "/v1/ci/info", proxy_url=self.proxy_url, timeout=self.timeout
        )
        if status != 200:
            raise CIMeshError(f"Peer '{peer_url}' /v1/ci/info returned HTTP {status}: {body.decode('utf-8', 'replace')}")
        return json.loads(body.decode("utf-8"))

    async def submit_encrypted_ci_job(
        self,
        peer_url: str,
        commit: VcsCommit,
        files: dict[str, bytes],
        baseline_tests_count: int = 0,
        amorphous_iterations: int = 6,
        run_python_tests: bool = False,
        run_rust_tests: bool = False,
    ) -> RemoteCIVerificationResult:
        """Encrypt commit bundle to peer's Hybrid PQ KEM key, run blind CI, and decrypt result."""
        t0 = time.perf_counter()
        try:
            info = await self.fetch_verifier_info(peer_url)
            peer_kem_pub = str(info["kem_public_key_b64"])
            peer_kem_alg = str(info["kem_alg"])
            verifier_id = str(info["verifier_id"])

            # Fresh one-time ephemeral reply keypair per CI verification request
            reply_kp = HybridKemKeyPair.generate(kem_alg=peer_kem_alg)
            job_payload = {
                "commit_hash": commit.commit_hash or commit.compute_hash(),
                "tree_root": commit.tree_root,
                "hash_alg": commit.hash_alg,
                "baseline_tests_count": baseline_tests_count,
                "amorphous_iterations": amorphous_iterations,
                "run_python_tests": run_python_tests,
                "run_rust_tests": run_rust_tests,
                "reply_kem_public_key_b64": reply_kp.public_key_b64,
                "reply_kem_alg": reply_kp.kem_alg,
                "files_b64": {
                    sanitize_relative_path(k): base64.b64encode(v).decode("ascii")
                    for k, v in sorted(files.items())
                },
            }
            sealed_job = seal_json(
                job_payload,
                recipient_public_key_b64=peer_kem_pub,
                recipient_kem_alg=peer_kem_alg,
                aad=CI_JOB_AAD,
            )
            req_bytes = json.dumps({"encrypted": True, "envelope": sealed_job.to_dict()}).encode("utf-8")
            status, _, resp_body = await _http_request(
                "POST",
                peer_url,
                "/v1/ci/verify",
                body=req_bytes,
                headers={"X-HidingFace-Encrypted": "1"},
                proxy_url=self.proxy_url,
                timeout=self.timeout,
            )
            if status != 200:
                return RemoteCIVerificationResult(
                    peer_url=peer_url,
                    verifier_id=verifier_id,
                    passed=False,
                    duration_ms=(time.perf_counter() - t0) * 1000,
                    attestation=None,
                    checks=(),
                    error=f"HTTP {status}: {resp_body.decode('utf-8', 'replace')[:200]}",
                )

            outer = json.loads(resp_body.decode("utf-8"))
            if not outer.get("encrypted") or "envelope" not in outer:
                raise EncryptionError("Peer returned unencrypted CI verification response.")
            decrypted = open_json(
                EncryptedEnvelope.from_dict(outer["envelope"]),
                reply_kp,
                expected_aad=CI_RESULT_AAD,
            )
            att_raw = decrypted.get("attestation")
            att = CIAttestation.from_dict(att_raw) if isinstance(att_raw, dict) else None
            return RemoteCIVerificationResult(
                peer_url=peer_url,
                verifier_id=str(decrypted.get("verifier_id", verifier_id)),
                passed=bool(decrypted.get("passed", False)),
                duration_ms=float(decrypted.get("duration_ms", (time.perf_counter() - t0) * 1000)),
                attestation=att,
                checks=tuple(decrypted.get("checks", ())),
            )
        except Exception as exc:
            return RemoteCIVerificationResult(
                peer_url=peer_url,
                verifier_id="",
                passed=False,
                duration_ms=(time.perf_counter() - t0) * 1000,
                attestation=None,
                checks=(),
                error=str(exc),
            )

    async def collect_quorum_and_merge(
        self,
        vcs: HidingFaceVCS,
        commit: VcsCommit,
        files: dict[str, bytes],
        peer_urls: list[str],
        baseline_tests_count: int = 0,
        amorphous_iterations: int = 6,
        run_python_tests: bool = False,
        run_rust_tests: bool = False,
    ) -> DecentralizedMeshMergeResult:
        """Fan out E2EE CI verification in parallel to M peers and auto-merge on K-of-M quorum."""
        gov = vcs.governance
        if not peer_urls:
            raise CIMeshError("At least one CI verifier peer URL is required.")

        results = await asyncio.gather(
            *(
                self.submit_encrypted_ci_job(
                    peer_url=u,
                    commit=commit,
                    files=files,
                    baseline_tests_count=baseline_tests_count,
                    amorphous_iterations=amorphous_iterations,
                    run_python_tests=run_python_tests,
                    run_rust_tests=run_rust_tests,
                )
                for u in peer_urls
            )
        )

        attested_commit = commit
        verified_ids: set[str] = set()
        expected_chash = commit.commit_hash or commit.compute_hash()
        for res in results:
            if not res.passed or res.attestation is None:
                continue
            att = res.attestation
            if att.commit_hash != expected_chash:
                continue
            v_ident = gov.ci_verifiers.get(att.verifier_id)
            if v_ident is None or att.sig_alg != v_ident.sig_alg:
                continue
            if att.verifier_id in verified_ids:
                continue
            if verify_payload(att.signable_payload(), att.signature, v_ident.public_key_b64, sig_alg=att.sig_alg):
                attested_commit = attested_commit.with_ci_attestation(att)
                verified_ids.add(att.verifier_id)

        if len(verified_ids) < gov.ci_quorum_threshold:
            return DecentralizedMeshMergeResult(
                merged=False,
                new_head=vcs.head,
                valid_attestations=len(verified_ids),
                required_ci_quorum=gov.ci_quorum_threshold,
                peer_results=tuple(results),
                reason=(
                    f"Private CI quorum not met: {len(verified_ids)} valid independent E2EE attestations "
                    f"< required {gov.ci_quorum_threshold}."
                ),
            )

        try:
            new_head = vcs.apply_commit(attested_commit, files)
        except VcsError as exc:
            return DecentralizedMeshMergeResult(
                merged=False,
                new_head=vcs.head,
                valid_attestations=len(verified_ids),
                required_ci_quorum=gov.ci_quorum_threshold,
                peer_results=tuple(results),
                reason=str(exc),
            )

        return DecentralizedMeshMergeResult(
            merged=True,
            new_head=new_head,
            valid_attestations=len(verified_ids),
            required_ci_quorum=gov.ci_quorum_threshold,
            peer_results=tuple(results),
            reason=(
                f"Merged via {len(verified_ids)}-of-{len(peer_urls)} private E2EE decentralized CI peers "
                f"(zero GitHub, zero plaintext on wire, zero verifier retention)."
            ),
        )

    async def relay_encrypted_swarm_message(self, relay_url: str, message_dict: dict[str, Any]) -> dict[str, Any]:
        """Post an already AES-256-GCM encrypted `EncryptedSwarmMessage` to a zero-knowledge blind relay."""
        status, _, body = await _http_request(
            "POST",
            relay_url,
            "/v1/swarms/relay",
            body=json.dumps(message_dict).encode("utf-8"),
            proxy_url=self.proxy_url,
            timeout=self.timeout,
        )
        if status != 200:
            raise CIMeshError(f"Blind swarm relay returned HTTP {status}: {body.decode('utf-8', 'replace')}")
        return json.loads(body.decode("utf-8"))

    async def fetch_relayed_swarm_messages(self, relay_url: str, swarm_id: str) -> list[dict[str, Any]]:
        """Fetch ciphertext-only relayed swarm messages from a zero-knowledge blind relay."""
        status, _, body = await _http_request(
            "GET",
            relay_url,
            f"/v1/swarms/relay/{swarm_id}",
            proxy_url=self.proxy_url,
            timeout=self.timeout,
        )
        if status != 200:
            raise CIMeshError(f"Blind swarm relay GET returned HTTP {status}: {body.decode('utf-8', 'replace')}")
        return list(json.loads(body.decode("utf-8")).get("messages", []))


async def sync_vcs_from_peers(
    local_vcs: HidingFaceVCS,
    peer_urls: list[str],
    initial_governance: GovernanceState | None = None,
    proxy_url: str | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Bootstrap or sync a full HidingFaceVCS repository directly from P2P peers (zero GitHub).

    Re-verifies every blob digest, M-of-N maintainer quorum, K-of-M decentralized CI
    attestations, and the unbypassable founder-proof malware gate locally.
    """
    if not peer_urls:
        raise CIMeshError("At least one peer URL is required for P2P VCS sync.")

    last_error = "No initialized VCS peer responded."
    for peer_url in peer_urls:
        try:
            status, _, head_body = await _http_request(
                "GET", peer_url, "/v1/vcs/head", proxy_url=proxy_url, timeout=timeout
            )
            if status != 200:
                last_error = f"{peer_url} /v1/vcs/head returned HTTP {status}"
                continue
            head_info = json.loads(head_body.decode("utf-8"))
            if not head_info.get("initialized"):
                last_error = f"{peer_url} VCS is not initialized."
                continue

            remote_history: list[str] = [validate_digest_hex(str(h)) for h in head_info.get("history", [])]
            if not remote_history:
                return {"synced_from": peer_url, "commits_applied": 0, "head": GENESIS_PARENT}

            if not local_vcs.is_initialized():
                # Use caller-pinned genesis governance if supplied; otherwise peer's genesis governance
                gov_dict = head_info.get("genesis_governance") or head_info.get("governance")
                gov = initial_governance or GovernanceState.from_dict(gov_dict)
                local_vcs.init_repo(gov)

            local_history = set(local_vcs.list_commits())
            applied = 0
            for chash in remote_history:
                if chash in local_history:
                    continue
                c_status, _, c_body = await _http_request(
                    "GET", peer_url, f"/v1/vcs/commits/{chash}", proxy_url=proxy_url, timeout=timeout
                )
                if c_status != 200:
                    raise CIMeshError(f"Failed fetching commit {chash[:12]} from {peer_url}: HTTP {c_status}")
                commit = VcsCommit.from_dict(json.loads(c_body.decode("utf-8")))
                files: dict[str, bytes] = {}
                for rel_path, expected_digest in commit.file_hashes.items():
                    clean_digest = validate_digest_hex(expected_digest)
                    b_status, _, blob_bytes = await _http_request(
                        "GET", peer_url, f"/v1/vcs/blobs/{clean_digest}", proxy_url=proxy_url, timeout=timeout
                    )
                    if b_status != 200:
                        raise CIMeshError(f"Failed fetching blob {clean_digest[:12]} from {peer_url}: HTTP {b_status}")
                    if hash_hex(blob_bytes, hash_alg=commit.hash_alg) != clean_digest:
                        raise CIMeshError(f"Peer '{peer_url}' returned corrupt blob for '{rel_path}'.")
                    files[rel_path] = blob_bytes
                # Full local fail-closed verification of malware gate, M-of-N quorum, and K-of-M CI
                local_vcs.apply_commit(commit, files)
                applied += 1

            return {
                "synced_from": peer_url,
                "commits_applied": applied,
                "total_commits": len(local_vcs.list_commits()),
                "head": local_vcs.head,
                "verified_locally": True,
            }
        except Exception as exc:
            last_error = f"{peer_url}: {exc}"
            continue

    raise CIMeshError(f"P2P VCS sync failed across all peers: {last_error}")
