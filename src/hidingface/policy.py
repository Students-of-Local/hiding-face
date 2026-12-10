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

from hidingface.types import (
    AssuranceLevel,
    ComplianceTier,
    ModelManifest,
    ModelMetadata,
    PolicyDecision,
    TransferAction,
)

DEFAULT_POLICY_NAME = "trace-act-hr11301"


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
