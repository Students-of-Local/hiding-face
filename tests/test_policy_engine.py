"""Tests for adaptive declarative TRACE Act compliance policy engine."""

from __future__ import annotations

import json
from pathlib import Path

from hidingface.policy import evaluate_metadata, list_bundled_policies, load_policy
from hidingface.types import AssuranceLevel, ComplianceTier, ModelMetadata, TransferAction


def test_bundled_policies_load_cleanly() -> None:
    names = list_bundled_policies()
    assert "trace-act-hr11301" in names
    assert "strict-zero-trust" in names
    assert "open-local-only" in names


def test_trace_act_classifies_open_local_model_without_kyc() -> None:
    policy = load_policy("trace-act-hr11301")
    meta = ModelMetadata(
        model_id="community/llama-local-8b",
        version="1.0.0",
        license="Apache-2.0",
        origin_country="US",
        parameters_billions=8.0,
    )
    decision = evaluate_metadata(meta, policy, TransferAction.DOWNLOAD)
    assert decision.tier == ComplianceTier.OPEN
    assert decision.attestation_required is False
    assert decision.allowed is True


def test_trace_act_gates_covered_origin_frontier_and_cyber_models() -> None:
    policy = load_policy("trace-act-hr11301")

    # 1. Covered origin country
    origin_covered = evaluate_metadata(
        ModelMetadata(model_id="ext/model-7b", version="1.0", license="MIT", origin_country="CN", parameters_billions=7.0),
        policy,
    )
    assert origin_covered.tier == ComplianceTier.COVERED
    assert origin_covered.attestation_required is True
    assert origin_covered.minimum_assurance == AssuranceLevel.KYC_L1

    # 2. Frontier threshold boundary (99.9B open vs 100.0B covered)
    below = evaluate_metadata(
        ModelMetadata(model_id="lab/model-99b", version="1.0", license="MIT", origin_country="US", parameters_billions=99.9),
        policy,
    )
    at_limit = evaluate_metadata(
        ModelMetadata(model_id="lab/model-100b", version="1.0", license="MIT", origin_country="US", parameters_billions=100.0),
        policy,
    )
    assert below.tier == ComplianceTier.OPEN
    assert at_limit.tier == ComplianceTier.COVERED
    assert at_limit.attestation_required is True

    # 3. Covered cyber category
    cyber = evaluate_metadata(
        ModelMetadata(
            model_id="sec/exploit-agent",
            version="1.0",
            license="MIT",
            origin_country="US",
            parameters_billions=3.0,
            categories=("offensive_cyber",),
        ),
        policy,
    )
    assert cyber.tier == ComplianceTier.COVERED
    assert cyber.attestation_required is True


def test_fail_closed_when_metadata_missing() -> None:
    policy = load_policy("trace-act-hr11301")
    unknown = ModelMetadata(
        model_id="anon/mystery",
        version="1.0",
        license="MIT",
        origin_country="",
        parameters_billions=None,
    )
    decision = evaluate_metadata(unknown, policy)
    assert decision.tier == ComplianceTier.COVERED
    assert decision.attestation_required is True


def test_open_local_only_policy_refuses_covered_models() -> None:
    policy = load_policy("open-local-only")
    frontier = ModelMetadata(
        model_id="lab/huge-200b",
        version="1.0",
        license="MIT",
        origin_country="US",
        parameters_billions=200.0,
    )
    decision = evaluate_metadata(frontier, policy)
    assert decision.tier == ComplianceTier.BLOCKED
    assert decision.allowed is False


def test_hot_swappable_custom_policy_json(tmp_path: Path) -> None:
    custom = tmp_path / "commerce-rule-2027.json"
    custom.write_text(
        json.dumps(
            {
                "policy_id": "commerce-rule-2027",
                "frontier_thresholds": {"min_parameters_billions": 50.0, "min_training_flops_exponent": 25.0},
                "covered_origin_countries": ["KP"],
                "minimum_assurance_level": "kyc_l2",
            }
        ),
        encoding="utf-8",
    )
    policy = load_policy(custom)
    d = evaluate_metadata(
        ModelMetadata(model_id="lab/mid-60b", version="1.0", license="MIT", origin_country="US", parameters_billions=60.0),
        policy,
    )
    assert d.tier == ComplianceTier.COVERED
    assert d.minimum_assurance == AssuranceLevel.KYC_L2
