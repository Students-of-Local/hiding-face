"""Model Trust Sectioning and Automatic Quant/LoRA Family Grouping.

Automatically groups related base models, quantizations (`Q4_K_M`, `Q8_0`,
`F16`, `BF16`, `FP8`, `IQ4_XS`, etc.), and LoRA adapters into standardized
families while strictly sectioning custom-trained models as `untrusted_custom`
until independent peer verification raises their model trust score:

- `standardized_verified`: Exact Merkle root pinned by M-of-N quorum or
  verified official publisher key; zero revocations; deep scan passed.
- `community_trusted`: Custom-trained model/quant/LoRA that passed deep malware
  & behavioral trojan probes and earned >= `PROMOTION_TRUST_THRESHOLD` (100)
  from >= `MIN_INDEPENDENT_VERIFIERS` (3) distinct verifiers with zero slashes.
- `untrusted_custom`: Default sectioned quarantine for newly published custom
  fine-tunes, unverified quants, and third-party LoRAs (`sandbox_required=True`).
- `quarantined_slashed`: Immediately locked out if any verifier catches malware,
  trojan beacons, or corrupted weights.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from hidingface._io import atomic_write_text, file_lock
from hidingface.crypto import DEFAULT_SIG_ALG, KeyPair, sign_payload, verify_payload
from hidingface.security import validate_digest_hex
from hidingface.types import ModelManifest

PROMOTION_TRUST_THRESHOLD = 100
MIN_INDEPENDENT_VERIFIERS = 3

QUANT_TAG_RE = re.compile(
    r"(?:^|[-_.])(BF16|FP16|F16|FP32|F32|FP8|Q8_0|Q6_K|Q5_K_M|Q5_K_S|Q5_0|Q4_K_M|Q4_K_S|Q4_0|Q3_K_M|Q3_K_S|Q2_K|IQ4_XS|IQ4_NL|IQ3_XXS|IQ2_XXS|LORA)(?:[-_.]|$)",
    re.I,
)


class ModelTrustTier(StrEnum):
    STANDARDIZED_VERIFIED = "standardized_verified"
    COMMUNITY_TRUSTED = "community_trusted"
    UNTRUSTED_CUSTOM = "untrusted_custom"
    QUARANTINED_SLASHED = "quarantined_slashed"

    @property
    def rank(self) -> int:
        return {
            ModelTrustTier.STANDARDIZED_VERIFIED: 3,
            ModelTrustTier.COMMUNITY_TRUSTED: 2,
            ModelTrustTier.UNTRUSTED_CUSTOM: 1,
            ModelTrustTier.QUARANTINED_SLASHED: 0,
        }[self]


def detect_quant_tag(manifest: ModelManifest) -> str:
    """Detect standardized quantization or adapter tag from manifest ID or filenames."""
    candidates = [manifest.metadata.model_id] + [Path(f.path).stem for f in manifest.files]
    for text in candidates:
        m = QUANT_TAG_RE.search(text)
        if m:
            return m.group(1).upper()
    if any(Path(f.path).suffix.lower() == ".gguf" for f in manifest.files):
        return "GGUF"
    if any(Path(f.path).suffix.lower() == ".safetensors" for f in manifest.files):
        return "SAFETENSORS"
    return "RAW"


def canonical_family_id(manifest: ModelManifest, base_model_root: str = "") -> str:
    """Derive a clean family grouping key by stripping quant/LoRA suffixes or binding base root."""
    if base_model_root:
        return f"family:{base_model_root[:16].lower()}"
    raw = manifest.metadata.model_id.strip().lower()
    # Strip trailing quant or lora tags like `-q4_k_m`, `-q8_0`, `-f16`, `-lora`
    cleaned = re.sub(
        r"[-_.](?:bf16|fp16|f16|fp32|f32|fp8|q8_0|q6_k|q5_k_m|q5_k_s|q5_0|q4_k_m|q4_k_s|q4_0|q3_k_m|q3_k_s|q2_k|iq4_xs|iq4_nl|iq3_xxs|iq2_xxs|lora)$",
        "",
        raw,
        flags=re.I,
    )
    return cleaned or raw


@dataclass(frozen=True)
class ModelVerificationAttestation:
    """Signed peer audit vouching that an exact model Merkle root passed malware & trojan checks."""

    merkle_root: str
    verifier_id: str
    verifier_public_key: str
    malware_scan_passed: bool
    behavioral_probe_passed: bool
    points_awarded: int
    timestamp: int
    signature: str = ""
    sig_alg: str = DEFAULT_SIG_ALG

    def signable_payload(self) -> dict[str, Any]:
        p: dict[str, Any] = {
            "merkle_root": self.merkle_root.lower(),
            "verifier_id": self.verifier_id,
            "verifier_public_key": self.verifier_public_key,
            "malware_scan_passed": self.malware_scan_passed,
            "behavioral_probe_passed": self.behavioral_probe_passed,
            "points_awarded": self.points_awarded,
            "timestamp": self.timestamp,
        }
        if self.sig_alg != DEFAULT_SIG_ALG:
            p["sig_alg"] = self.sig_alg
        return p

    def to_dict(self) -> dict[str, Any]:
        out = self.signable_payload()
        out["signature"] = self.signature
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ModelVerificationAttestation:
        return cls(
            merkle_root=str(data["merkle_root"]).lower(),
            verifier_id=str(data["verifier_id"]),
            verifier_public_key=str(data["verifier_public_key"]),
            malware_scan_passed=bool(data["malware_scan_passed"]),
            behavioral_probe_passed=bool(data["behavioral_probe_passed"]),
            points_awarded=int(data["points_awarded"]),
            timestamp=int(data["timestamp"]),
            signature=str(data.get("signature", "")),
            sig_alg=str(data.get("sig_alg", DEFAULT_SIG_ALG)).strip().lower(),
        )


def create_model_verification_attestation(
    merkle_root: str,
    verifier_id: str,
    verifier_key: KeyPair,
    malware_scan_passed: bool = True,
    behavioral_probe_passed: bool = True,
    points_awarded: int = 40,
    now: int | None = None,
) -> ModelVerificationAttestation:
    validate_digest_hex(merkle_root)
    ts = int(time.time()) if now is None else int(now)
    bounded_pts = max(0, min(50, int(points_awarded)))  # Cap per-verifier points so no single verifier can solo-promote
    unsigned = ModelVerificationAttestation(
        merkle_root=merkle_root.lower(),
        verifier_id=verifier_id,
        verifier_public_key=verifier_key.public_key_b64,
        malware_scan_passed=malware_scan_passed,
        behavioral_probe_passed=behavioral_probe_passed,
        points_awarded=bounded_pts,
        timestamp=ts,
        signature="",
        sig_alg=verifier_key.sig_alg,
    )
    sig = sign_payload(unsigned.signable_payload(), verifier_key.private_key_b64, sig_alg=verifier_key.sig_alg)
    return ModelVerificationAttestation(
        merkle_root=unsigned.merkle_root,
        verifier_id=unsigned.verifier_id,
        verifier_public_key=unsigned.verifier_public_key,
        malware_scan_passed=unsigned.malware_scan_passed,
        behavioral_probe_passed=unsigned.behavioral_probe_passed,
        points_awarded=unsigned.points_awarded,
        timestamp=unsigned.timestamp,
        signature=sig,
        sig_alg=unsigned.sig_alg,
    )


@dataclass
class ModelTrustRecord:
    merkle_root: str
    standardized_verified: bool = False
    base_model_merkle_root: str = ""
    trust_score: int = 0
    verifier_ids: list[str] | None = None
    slashed: bool = False
    slash_reason: str = ""

    def __post_init__(self) -> None:
        if self.verifier_ids is None:
            self.verifier_ids = []

    @property
    def tier(self) -> ModelTrustTier:
        if self.slashed:
            return ModelTrustTier.QUARANTINED_SLASHED
        if self.standardized_verified:
            return ModelTrustTier.STANDARDIZED_VERIFIED
        if (
            self.trust_score >= PROMOTION_TRUST_THRESHOLD
            and len(set(self.verifier_ids or [])) >= MIN_INDEPENDENT_VERIFIERS
        ):
            return ModelTrustTier.COMMUNITY_TRUSTED
        return ModelTrustTier.UNTRUSTED_CUSTOM

    @property
    def sandbox_required(self) -> bool:
        return self.tier in (ModelTrustTier.UNTRUSTED_CUSTOM, ModelTrustTier.QUARANTINED_SLASHED)

    def to_dict(self) -> dict[str, Any]:
        return {
            "merkle_root": self.merkle_root,
            "tier": self.tier.value,
            "standardized_verified": self.standardized_verified,
            "base_model_merkle_root": self.base_model_merkle_root,
            "trust_score": self.trust_score,
            "independent_verifiers": len(set(self.verifier_ids or [])),
            "verifier_ids": sorted(set(self.verifier_ids or [])),
            "sandbox_required": self.sandbox_required,
            "slashed": self.slashed,
            "slash_reason": self.slash_reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ModelTrustRecord:
        return cls(
            merkle_root=str(data["merkle_root"]).lower(),
            standardized_verified=bool(data.get("standardized_verified", False)),
            base_model_merkle_root=str(data.get("base_model_merkle_root", "")).lower(),
            trust_score=int(data.get("trust_score", 0)),
            verifier_ids=[str(v) for v in data.get("verifier_ids", [])],
            slashed=bool(data.get("slashed", False)),
            slash_reason=str(data.get("slash_reason", "")),
        )


class ModelTrustRegistry:
    """Durable registry tracking standardized verified roots, custom trust scores, and slashes."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._records: dict[str, ModelTrustRecord] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self._records = {
            r["merkle_root"].lower(): ModelTrustRecord.from_dict(r) for r in data.get("records", [])
        }

    def _save(self) -> None:
        payload = {"records": [r.to_dict() for r in sorted(self._records.values(), key=lambda x: x.merkle_root)]}
        atomic_write_text(self.path, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    def get_record(self, merkle_root: str) -> ModelTrustRecord:
        root = merkle_root.lower()
        return self._records.get(root, ModelTrustRecord(merkle_root=root))

    def pin_standardized_verified(self, merkle_root: str, base_model_merkle_root: str = "") -> ModelTrustRecord:
        root = validate_digest_hex(merkle_root)
        base = validate_digest_hex(base_model_merkle_root) if base_model_merkle_root else ""
        with file_lock(self.path):
            self._load()
            rec = self._records.get(root, ModelTrustRecord(merkle_root=root))
            rec.standardized_verified = True
            if base:
                rec.base_model_merkle_root = base
            rec.slashed = False
            rec.slash_reason = ""
            self._records[root] = rec
            self._save()
            return rec

    def register_custom_model(self, merkle_root: str, base_model_merkle_root: str = "") -> ModelTrustRecord:
        """Section a newly trained custom model/quant/LoRA into `untrusted_custom` until audited."""
        root = validate_digest_hex(merkle_root)
        base = validate_digest_hex(base_model_merkle_root) if base_model_merkle_root else ""
        with file_lock(self.path):
            self._load()
            rec = self._records.get(root, ModelTrustRecord(merkle_root=root))
            if base:
                rec.base_model_merkle_root = base
            self._records[root] = rec
            self._save()
            return rec

    def record_attestation(self, att: ModelVerificationAttestation) -> ModelTrustRecord:
        """Apply a cryptographically verified peer audit to raise a custom model's trust score."""
        if not verify_payload(
            att.signable_payload(), att.signature, att.verifier_public_key, sig_alg=att.sig_alg
        ):
            raise ValueError("ModelVerificationAttestation cryptographic signature failed.")
        if not (att.malware_scan_passed and att.behavioral_probe_passed):
            raise ValueError("Cannot award trust score to a model that failed malware or behavioral checks.")

        root = validate_digest_hex(att.merkle_root)
        with file_lock(self.path):
            self._load()
            rec = self._records.get(root, ModelTrustRecord(merkle_root=root))
            if rec.slashed:
                raise ValueError("Cannot award trust to a slashed/quarantined model.")
            assert rec.verifier_ids is not None
            if att.verifier_id not in rec.verifier_ids:
                rec.verifier_ids.append(att.verifier_id)
                rec.trust_score += min(50, max(0, att.points_awarded))
            self._records[root] = rec
            self._save()
            return rec

    def slash_model(self, merkle_root: str, reason: str) -> ModelTrustRecord:
        root = validate_digest_hex(merkle_root)
        with file_lock(self.path):
            self._load()
            rec = self._records.get(root, ModelTrustRecord(merkle_root=root))
            rec.slashed = True
            rec.standardized_verified = False
            rec.trust_score = 0
            rec.slash_reason = reason.strip() or "Slashed by peer security audit."
            self._records[root] = rec
            self._save()
            return rec


def auto_group_manifests(
    manifests: list[ModelManifest],
    trust_registry: ModelTrustRegistry,
) -> dict[str, Any]:
    """Auto-group models, quants, and LoRAs by family AND section by trust tier."""
    families: dict[str, dict[str, Any]] = {}
    sections: dict[str, list[dict[str, Any]]] = {
        ModelTrustTier.STANDARDIZED_VERIFIED.value: [],
        ModelTrustTier.COMMUNITY_TRUSTED.value: [],
        ModelTrustTier.UNTRUSTED_CUSTOM.value: [],
        ModelTrustTier.QUARANTINED_SLASHED.value: [],
    }

    # Build lookup from merkle_root -> canonical family name for base models
    root_to_family: dict[str, str] = {}
    for m in manifests:
        rec = trust_registry.get_record(m.merkle_root)
        if not rec.base_model_merkle_root:
            root_to_family[m.merkle_root] = canonical_family_id(m)

    for m in manifests:
        rec = trust_registry.get_record(m.merkle_root)
        quant = detect_quant_tag(m)
        fam_id = (
            root_to_family.get(rec.base_model_merkle_root)
            or canonical_family_id(m, base_model_root=rec.base_model_merkle_root)
        )
        item = {
            "model_id": m.metadata.model_id,
            "version": m.metadata.version,
            "merkle_root": m.merkle_root,
            "quant_tag": quant,
            "total_bytes": m.total_bytes,
            "trust": rec.to_dict(),
        }
        sections[rec.tier.value].append(item)
        fam = families.setdefault(
            fam_id,
            {
                "family_id": fam_id,
                "highest_trust_tier": rec.tier.value,
                "variants": [],
            },
        )
        fam["variants"].append(item)
        if rec.tier.rank > ModelTrustTier(fam["highest_trust_tier"]).rank:
            fam["highest_trust_tier"] = rec.tier.value

    for fam in families.values():
        fam["variants"].sort(
            key=lambda x: (-ModelTrustTier(x["trust"]["tier"]).rank, x["quant_tag"], x["model_id"])
        )

    ordered_families = sorted(
        families.values(),
        key=lambda f: (-ModelTrustTier(f["highest_trust_tier"]).rank, f["family_id"]),
    )
    return {
        "families": ordered_families,
        "sections": sections,
    }
