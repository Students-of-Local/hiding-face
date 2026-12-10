"""Direct Train-and-Publish Pipeline with Verifiable Provenance for Hiding Face.

Lets developers train, fine-tune, or quantize local models (PyTorch, MLX,
llama.cpp, LoRA) and publish safe checkpoints directly into a local
content-addressed Hiding Face store ready for P2P seeding and paid inference:

1. Runs fail-closed deep malware, polyglot, SSTI, and container validation
   (`scan_artifact_deep`) on every file in the checkpoint.
2. Optionally runs `BehavioralTrojanProbe` against a local `InferenceBackend`
   to screen for covert beacons, exfiltration URLs, or sleeper payloads.
3. Binds cryptographic `TrainingProvenance` (base model Merkle root, dataset
   digest, training steps, hyperparameter hash, trainer mask ID) into the
   signed manifest (Ed25519, NIST FIPS 204 ML-DSA-65, or Hybrid).
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hidingface.catalog import ModelTrustRegistry
from hidingface.crypto import DEFAULT_HASH_ALG, KeyPair, canonical_json_bytes, sha256_hex
from hidingface.inference import InferenceBackend
from hidingface.policy import DEFAULT_POLICY_NAME, PolicyRulepack, evaluate_manifest, load_policy
from hidingface.scanner import BehavioralTrojanProbe, MalwareScanReport, TrojanProbeReport, scan_artifact_deep
from hidingface.security import SecurityError, validate_digest_hex
from hidingface.store import DEFAULT_CHUNK_SIZE, ModelStore
from hidingface.types import ModelManifest, ModelMetadata, PolicyDecision, TransferAction


@dataclass(frozen=True)
class TrainingProvenance:
    """Verifiable provenance record describing how a checkpoint was produced."""

    base_model_merkle_root: str = ""
    training_steps: int = 0
    dataset_digest: str = ""
    hyperparams_hash: str = ""
    framework: str = "custom"
    reproducible_seed: int | None = None
    trainer_mask_id: str = ""

    def __post_init__(self) -> None:
        if self.base_model_merkle_root:
            validate_digest_hex(self.base_model_merkle_root)
        if self.dataset_digest:
            validate_digest_hex(self.dataset_digest)
        if self.training_steps < 0:
            raise ValueError("training_steps cannot be negative.")

    @classmethod
    def from_hyperparams(
        cls,
        hyperparams: dict[str, Any],
        base_model_merkle_root: str = "",
        training_steps: int = 0,
        dataset_digest: str = "",
        framework: str = "custom",
        reproducible_seed: int | None = None,
        trainer_mask_id: str = "",
    ) -> TrainingProvenance:
        hp_hash = sha256_hex(canonical_json_bytes(hyperparams))
        return cls(
            base_model_merkle_root=base_model_merkle_root,
            training_steps=training_steps,
            dataset_digest=dataset_digest,
            hyperparams_hash=hp_hash,
            framework=framework,
            reproducible_seed=reproducible_seed,
            trainer_mask_id=trainer_mask_id,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_model_merkle_root": self.base_model_merkle_root,
            "training_steps": self.training_steps,
            "dataset_digest": self.dataset_digest,
            "hyperparams_hash": self.hyperparams_hash,
            "framework": self.framework,
            "reproducible_seed": self.reproducible_seed,
            "trainer_mask_id": self.trainer_mask_id,
        }

    def provenance_digest(self) -> str:
        return sha256_hex(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True)
class PublishCheckpointResult:
    manifest: ModelManifest
    decision: PolicyDecision
    provenance: TrainingProvenance
    scan_reports: tuple[MalwareScanReport, ...]
    trojan_probe: TrojanProbeReport | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.manifest.metadata.model_id,
            "merkle_root": self.manifest.merkle_root,
            "hash_alg": self.manifest.hash_alg,
            "sig_alg": self.manifest.sig_alg,
            "total_bytes": self.manifest.total_bytes,
            "total_chunks": self.manifest.total_chunks,
            "compliance": self.decision.to_dict(),
            "provenance": self.provenance.to_dict(),
            "provenance_digest": self.provenance.provenance_digest(),
            "scan_reports": [r.to_dict() for r in self.scan_reports],
            "trojan_probe": self.trojan_probe.to_dict() if self.trojan_probe else None,
        }


class TrainingPublisher:
    """Publish freshly trained or fine-tuned checkpoints directly into Hiding Face."""

    def __init__(
        self,
        store: ModelStore,
        policy: PolicyRulepack | None = None,
    ) -> None:
        self.store = store
        self.policy = policy or load_policy(DEFAULT_POLICY_NAME)

    def publish_checkpoint(
        self,
        checkpoint_path: Path,
        metadata: ModelMetadata,
        provenance: TrainingProvenance,
        signing_key: KeyPair | None = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        hash_alg: str = DEFAULT_HASH_ALG,
        probe_backend: InferenceBackend | None = None,
    ) -> PublishCheckpointResult:
        src = checkpoint_path.expanduser().resolve()
        if not src.exists():
            raise FileNotFoundError(f"Checkpoint path '{checkpoint_path}' does not exist.")

        files = [src] if src.is_file() else [p for p in sorted(src.rglob("*")) if not p.is_dir()]
        if not files:
            raise ValueError(f"Checkpoint directory '{checkpoint_path}' contains no files.")

        scan_reports: list[MalwareScanReport] = []
        for fpath in files:
            rep = scan_artifact_deep(fpath)
            scan_reports.append(rep)
            if not rep.safe:
                raise SecurityError(
                    f"Checkpoint rejected by malware/structure scanner on '{rep.path}': "
                    + "; ".join(rep.findings)
                )

        # Embed verifiable provenance digest in metadata description without breaking schema v1
        prov_tag = f"[provenance:{provenance.provenance_digest()[:16]} framework={provenance.framework} steps={provenance.training_steps}]"
        merged_desc = f"{metadata.description} {prov_tag}".strip() if metadata.description else prov_tag
        enriched_meta = ModelMetadata(
            model_id=metadata.model_id,
            version=metadata.version,
            license=metadata.license,
            origin_country=metadata.origin_country,
            parameters_billions=metadata.parameters_billions,
            training_flops_exponent=metadata.training_flops_exponent,
            categories=metadata.categories,
            description=merged_desc,
            publisher_fingerprint=metadata.publisher_fingerprint,
        )

        manifest = self.store.pack_model(
            source_path=src,
            metadata=enriched_meta,
            policy=self.policy,
            chunk_size=chunk_size,
            signing_key=signing_key,
            hash_alg=hash_alg,
        )

        # Optional behavioral trojan / spy-model canary screen before accepting checkpoint
        probe_result: TrojanProbeReport | None = None
        if probe_backend is not None:
            probe_result = asyncio.run(BehavioralTrojanProbe().probe(probe_backend, manifest))
            if not probe_result.passed:
                # Fail closed: remove manifest from store if behavioral spy probe fails
                self.store.manifest_path(manifest.merkle_root).unlink(missing_ok=True)
                raise SecurityError(
                    "Checkpoint rejected by behavioral trojan/spy-model probe: "
                    + "; ".join(probe_result.findings)
                )

        # Save sidecar provenance record alongside local state
        prov_dir = self.store.state_dir / "provenance"
        prov_dir.mkdir(parents=True, exist_ok=True)
        (prov_dir / f"{manifest.merkle_root}.json").write_text(
            json.dumps(
                {
                    "merkle_root": manifest.merkle_root,
                    "model_id": manifest.metadata.model_id,
                    "provenance": provenance.to_dict(),
                    "provenance_digest": provenance.provenance_digest(),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )

        # Section newly custom-trained checkpoints into `untrusted_custom` until peer audits raise trust
        ModelTrustRegistry(self.store.state_dir / "model_trust.json").register_custom_model(
            manifest.merkle_root,
            base_model_merkle_root=provenance.base_model_merkle_root,
        )

        decision = evaluate_manifest(manifest, self.policy, TransferAction.UPLOAD)
        return PublishCheckpointResult(
            manifest=manifest,
            decision=decision,
            provenance=provenance,
            scan_reports=tuple(scan_reports),
            trojan_probe=probe_result,
        )
