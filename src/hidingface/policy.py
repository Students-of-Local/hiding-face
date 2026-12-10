"""Adaptive Declarative Compliance Policy Engine.

Evaluates model manifests against versioned JSON rulepacks (starting with the
proposed U.S. TRACE Act H.R. 11301 baseline) so operators can adapt immediately
as legislation or Commerce Department rulemaking changes, with zero code edits.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hidingface.crypto import (
    DEFAULT_SIG_ALG,
    KeyPair,
    UnsupportedAlgorithmError,
    sign_payload,
    verify_payload,
)
from hidingface.types import (
    AssuranceLevel,
    ComplianceTier,
    ModelManifest,
    ModelMetadata,
    PolicyDecision,
    TransferAction,
)

DEFAULT_POLICY_NAME = "trace-act-hr11301"


class PolicySignatureError(ValueError):
    """Raised when a signed policy rulepack fails cryptographic verification."""


@dataclass(frozen=True)
class PolicyRulepack:
    policy_id: str
    version: str
    title: str
    effective_date: str
    source_reference: str
    fail_closed_on_missing_metadata: bool
    require_attestation_for_covered_upload: bool
    require_attestation_for_covered_download: bool
    refuse_all_covered_models: bool
    block_unsafe_weight_formats: bool
    allowed_weight_extensions: frozenset[str]
    blocked_weight_extensions: frozenset[str]
    covered_origin_countries: frozenset[str]
    covered_categories: frozenset[str]
    min_parameters_billions: float
    min_training_flops_exponent: float
    minimum_assurance_level: AssuranceLevel
    max_attestation_ttl_seconds: int

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyRulepack:
        thresholds = data.get("frontier_thresholds", {})
        return cls(
            policy_id=str(data["policy_id"]),
            version=str(data.get("version", "1.0.0")),
            title=str(data.get("title", data["policy_id"])),
            effective_date=str(data.get("effective_date", "")),
            source_reference=str(data.get("source_reference", "")),
            fail_closed_on_missing_metadata=bool(data.get("fail_closed_on_missing_metadata", True)),
            require_attestation_for_covered_upload=bool(data.get("require_attestation_for_covered_upload", True)),
            require_attestation_for_covered_download=bool(data.get("require_attestation_for_covered_download", True)),
            refuse_all_covered_models=bool(data.get("refuse_all_covered_models", False)),
            block_unsafe_weight_formats=bool(data.get("block_unsafe_weight_formats", True)),
            allowed_weight_extensions=frozenset(
                str(e).lower() for e in data.get("allowed_weight_extensions", ())
            ),
            blocked_weight_extensions=frozenset(
                str(e).lower() for e in data.get("blocked_weight_extensions", ())
            ),
            covered_origin_countries=frozenset(
                str(c).upper() for c in data.get("covered_origin_countries", ())
            ),
            covered_categories=frozenset(
                str(c).lower() for c in data.get("covered_categories", ())
            ),
            min_parameters_billions=float(thresholds.get("min_parameters_billions", 100.0)),
            min_training_flops_exponent=float(thresholds.get("min_training_flops_exponent", 26.0)),
            minimum_assurance_level=AssuranceLevel(str(data.get("minimum_assurance_level", "kyc_l1"))),
            max_attestation_ttl_seconds=int(data.get("max_attestation_ttl_seconds", 86400)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "version": self.version,
            "title": self.title,
            "effective_date": self.effective_date,
            "source_reference": self.source_reference,
            "fail_closed_on_missing_metadata": self.fail_closed_on_missing_metadata,
            "require_attestation_for_covered_upload": self.require_attestation_for_covered_upload,
            "require_attestation_for_covered_download": self.require_attestation_for_covered_download,
            "refuse_all_covered_models": self.refuse_all_covered_models,
            "block_unsafe_weight_formats": self.block_unsafe_weight_formats,
            "allowed_weight_extensions": sorted(self.allowed_weight_extensions),
            "blocked_weight_extensions": sorted(self.blocked_weight_extensions),
            "covered_origin_countries": sorted(self.covered_origin_countries),
            "covered_categories": sorted(self.covered_categories),
            "frontier_thresholds": {
                "min_parameters_billions": self.min_parameters_billions,
                "min_training_flops_exponent": self.min_training_flops_exponent,
            },
            "minimum_assurance_level": self.minimum_assurance_level.value,
            "max_attestation_ttl_seconds": self.max_attestation_ttl_seconds,
        }


def _policy_search_dirs() -> list[Path]:
    pkg_dir = Path(__file__).resolve().parent
    return [
        pkg_dir / "_policies",
        pkg_dir.parents[1] / "policy",
    ]


def list_bundled_policies() -> list[str]:
    names: set[str] = set()
    for directory in _policy_search_dirs():
        if directory.is_dir():
            for p in directory.glob("*.json"):
                if p.stem == "courage-family":
                    continue
                names.add(p.stem)
    return sorted(names)


def load_policy(policy_ref: str | Path = DEFAULT_POLICY_NAME) -> PolicyRulepack:
    """Load a policy rulepack by bundled name or explicit JSON file path."""
    path = Path(policy_ref)
    if path.is_file():
        return PolicyRulepack.from_dict(json.loads(path.read_text(encoding="utf-8")))
    name = str(policy_ref).removesuffix(".json")
    for directory in _policy_search_dirs():
        candidate = directory / f"{name}.json"
        if candidate.is_file():
            return PolicyRulepack.from_dict(json.loads(candidate.read_text(encoding="utf-8")))
    available = ", ".join(list_bundled_policies()) or "<none>"
    raise FileNotFoundError(
        f"Policy rulepack '{policy_ref}' not found. Bundled policies: {available}."
    )


def compose_policies(policies: list[PolicyRulepack] | tuple[PolicyRulepack, ...]) -> PolicyRulepack:
    """Compose multiple jurisdiction rulepacks using strictest-wins lattice semantics.

    Produces a single deterministic PolicyRulepack enforcing the union of all
    covered countries, covered categories, and blocked formats, the intersection
    of allowed extensions, the lowest frontier compute/parameter thresholds, the
    highest required assurance level, and the shortest attestation TTL.
    """
    items = list(policies)
    if not items:
        raise ValueError("compose_policies requires at least one PolicyRulepack.")
    if len(items) == 1:
        return items[0]

    unique_ids = sorted({p.policy_id for p in items})
    if len(unique_ids) == 1:
        composed_id = unique_ids[0]
    else:
        composed_id = "composed:" + "+".join(unique_ids)

    blocked_ext = frozenset().union(*(p.blocked_weight_extensions for p in items))
    non_empty_allowed = [p.allowed_weight_extensions for p in items if p.allowed_weight_extensions]
    if non_empty_allowed:
        allowed_ext = frozenset.intersection(*non_empty_allowed) - blocked_ext
    else:
        allowed_ext = frozenset()

    strictest_assurance = max(items, key=lambda p: p.minimum_assurance_level.rank).minimum_assurance_level
    effective_dates = sorted({p.effective_date for p in items if p.effective_date})
    refs = sorted({p.source_reference for p in items if p.source_reference})

    return PolicyRulepack(
        policy_id=composed_id,
        version="1.0.0",
        title=" + ".join(sorted({p.title for p in items})),
        effective_date=effective_dates[-1] if effective_dates else "",
        source_reference="; ".join(refs),
        fail_closed_on_missing_metadata=any(p.fail_closed_on_missing_metadata for p in items),
        require_attestation_for_covered_upload=any(p.require_attestation_for_covered_upload for p in items),
        require_attestation_for_covered_download=any(p.require_attestation_for_covered_download for p in items),
        refuse_all_covered_models=any(p.refuse_all_covered_models for p in items),
        block_unsafe_weight_formats=any(p.block_unsafe_weight_formats for p in items),
        allowed_weight_extensions=allowed_ext,
        blocked_weight_extensions=blocked_ext,
        covered_origin_countries=frozenset().union(*(p.covered_origin_countries for p in items)),
        covered_categories=frozenset().union(*(p.covered_categories for p in items)),
        min_parameters_billions=min(p.min_parameters_billions for p in items),
        min_training_flops_exponent=min(p.min_training_flops_exponent for p in items),
        minimum_assurance_level=strictest_assurance,
        max_attestation_ttl_seconds=min(p.max_attestation_ttl_seconds for p in items),
    )


def load_policies(policy_refs: list[str | Path] | tuple[str | Path, ...]) -> PolicyRulepack:
    """Load one or more policy rulepacks and compose them strictest-wins."""
    if not policy_refs:
        return load_policy(DEFAULT_POLICY_NAME)
    loaded = [load_policy(ref) for ref in policy_refs]
    return compose_policies(loaded)


def sign_policy_dict(
    policy_data: dict[str, Any],
    signing_key: KeyPair,
    sig_alg: str = DEFAULT_SIG_ALG,
) -> dict[str, Any]:
    """Attach a cryptographic signature block to a policy rulepack dict."""
    body = {k: v for k, v in policy_data.items() if k != "policy_signature"}
    sig = sign_payload(body, signing_key.private_key_b64, sig_alg=sig_alg)
    signed = dict(body)
    signed["policy_signature"] = {
        "public_key": signing_key.public_key_b64,
        "sig_alg": sig_alg.strip().lower(),
        "signature": sig,
    }
    return signed


def verify_policy_signature(
    policy_data: dict[str, Any],
    trusted_public_keys: set[str] | None = None,
) -> None:
    """Fail-closed verification of a cryptographically signed policy rulepack."""
    sig_block = policy_data.get("policy_signature")
    if not isinstance(sig_block, dict):
        raise PolicySignatureError("Policy rulepack is missing a 'policy_signature' block.")
    pub_key = str(sig_block.get("public_key", "")).strip()
    sig_alg = str(sig_block.get("sig_alg", DEFAULT_SIG_ALG)).strip().lower()
    signature = str(sig_block.get("signature", "")).strip()
    if not pub_key or not signature:
        raise PolicySignatureError("Policy signature block requires non-empty 'public_key' and 'signature'.")
    if trusted_public_keys is not None and pub_key not in trusted_public_keys:
        raise PolicySignatureError("Policy signer public key is not in the trusted policy signers set.")
    body = {k: v for k, v in policy_data.items() if k != "policy_signature"}
    try:
        ok = verify_payload(body, signature, pub_key, sig_alg=sig_alg)
    except UnsupportedAlgorithmError as exc:
        raise PolicySignatureError(str(exc)) from exc
    if not ok:
        raise PolicySignatureError("Policy rulepack cryptographic signature verification failed.")


def load_signed_policy(
    path: str | Path,
    trusted_public_keys: set[str] | None = None,
) -> PolicyRulepack:
    """Verify and load a cryptographically signed policy rulepack JSON file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    verify_policy_signature(data, trusted_public_keys=trusted_public_keys)
    return PolicyRulepack.from_dict(data)


def evaluate_metadata(
    meta: ModelMetadata,
    policy: PolicyRulepack,
    action: TransferAction = TransferAction.DOWNLOAD,
    unsafe_files: tuple[str, ...] = (),
) -> PolicyDecision:
    """Pure classification core: determine tier and attestation requirement."""
    reasons: list[str] = []

    if policy.block_unsafe_weight_formats and unsafe_files:
        return PolicyDecision(
            tier=ComplianceTier.BLOCKED,
            attestation_required=False,
            allowed=False,
            policy_id=policy.policy_id,
            reasons=tuple(f"Unsafe weight file blocked: {f}" for f in unsafe_files),
            minimum_assurance=AssuranceLevel.NONE,
        )

    covered_triggers: list[str] = []

    origin = meta.origin_country.upper().strip()
    if not origin or origin in ("UNKNOWN", "UNSPECIFIED"):
        if policy.fail_closed_on_missing_metadata:
            covered_triggers.append("Missing origin_country triggers fail-closed covered classification.")
    elif origin in policy.covered_origin_countries:
        covered_triggers.append(f"Origin country '{origin}' is listed in covered_origin_countries.")

    if meta.parameters_billions is None:
        if policy.fail_closed_on_missing_metadata:
            covered_triggers.append("Missing parameters_billions triggers fail-closed covered classification.")
    elif meta.parameters_billions >= policy.min_parameters_billions:
        covered_triggers.append(
            f"Parameter count ({meta.parameters_billions:g}B) meets or exceeds frontier threshold ({policy.min_parameters_billions:g}B)."
        )

    if (
        meta.training_flops_exponent is not None
        and meta.training_flops_exponent >= policy.min_training_flops_exponent
    ):
        covered_triggers.append(
            f"Training compute (10^{meta.training_flops_exponent:g} FLOPs) meets or exceeds threshold (10^{policy.min_training_flops_exponent:g})."
        )

    matched_cats = sorted(policy.covered_categories.intersection(meta.categories))
    if matched_cats:
        covered_triggers.append(f"Model category matches covered scope: {', '.join(matched_cats)}.")

    if covered_triggers:
        if policy.refuse_all_covered_models:
            return PolicyDecision(
                tier=ComplianceTier.BLOCKED,
                attestation_required=True,
                allowed=False,
                policy_id=policy.policy_id,
                reasons=tuple(covered_triggers + ["Active policy refuses all covered models locally."]),
                minimum_assurance=policy.minimum_assurance_level,
            )
        req = (
            policy.require_attestation_for_covered_upload
            if action == TransferAction.UPLOAD
            else policy.require_attestation_for_covered_download
        )
        return PolicyDecision(
            tier=ComplianceTier.COVERED,
            attestation_required=req,
            allowed=True,
            policy_id=policy.policy_id,
            reasons=tuple(covered_triggers),
            minimum_assurance=policy.minimum_assurance_level if req else AssuranceLevel.NONE,
        )

    reasons.append("Model is below frontier thresholds and outside covered jurisdictions and categories.")
    return PolicyDecision(
        tier=ComplianceTier.OPEN,
        attestation_required=False,
        allowed=True,
        policy_id=policy.policy_id,
        reasons=tuple(reasons),
        minimum_assurance=AssuranceLevel.NONE,
    )


def evaluate_manifest(
    manifest: ModelManifest,
    policy: PolicyRulepack,
    action: TransferAction = TransferAction.DOWNLOAD,
) -> PolicyDecision:
    unsafe_files: list[str] = []
    for entry in manifest.files:
        ext = Path(entry.path).suffix.lower()
        if not entry.format_safe or ext in policy.blocked_weight_extensions:
            unsafe_files.append(entry.path)
        elif policy.allowed_weight_extensions and ext not in policy.allowed_weight_extensions:
            unsafe_files.append(entry.path)
    return evaluate_metadata(
        meta=manifest.metadata,
        policy=policy,
        action=action,
        unsafe_files=tuple(unsafe_files),
    )
