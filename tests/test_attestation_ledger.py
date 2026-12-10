"""Tests for zero-PII Compliance Attestation Tokens and tamper-evident receipt ledger."""

from __future__ import annotations

from pathlib import Path

import pytest

from hidingface.attestation import (
    AttestationError,
    LocalEd25519IAP,
    ReceiptLedger,
    TrustedIssuerRegistry,
    decode_token_header,
    encode_token_header,
    verify_attestation_token,
)
from hidingface.crypto import KeyPair
from hidingface.types import (
    AssuranceLevel,
    ComplianceAttestationToken,
    ComplianceTier,
    TransferAction,
)


def test_valid_token_roundtrip_and_failure_modes() -> None:
    iap = LocalEd25519IAP("regulated-iap-us", "key-2026", KeyPair.generate())
    registry = TrustedIssuerRegistry([iap.trusted_key])

    now = 1_800_000_000
    tok = iap.issue_token(
        subject_secret="user-opaque-991",
        scopes=(TransferAction.DOWNLOAD,),
        assurance_level=AssuranceLevel.KYC_L1,
        jurisdiction_cleared=True,
        ttl_seconds=1800,
        now=now,
    )
    decoded = decode_token_header(encode_token_header(tok))
    verify_attestation_token(decoded, registry, TransferAction.DOWNLOAD, AssuranceLevel.KYC_L1, now=now + 60)

    # Expired token fails
    with pytest.raises(AttestationError, match="expired"):
        verify_attestation_token(decoded, registry, TransferAction.DOWNLOAD, AssuranceLevel.KYC_L1, now=now + 1801)

    # Wrong scope fails
    with pytest.raises(AttestationError, match="scope"):
        verify_attestation_token(decoded, registry, TransferAction.UPLOAD, AssuranceLevel.KYC_L1, now=now + 60)

    # Insufficient assurance fails
    with pytest.raises(AttestationError, match="assurance"):
        verify_attestation_token(decoded, registry, TransferAction.DOWNLOAD, AssuranceLevel.KYC_L2, now=now + 60)

    # Untrusted issuer fails
    empty_registry = TrustedIssuerRegistry()
    with pytest.raises(AttestationError, match="trusted issuer"):
        verify_attestation_token(decoded, empty_registry, TransferAction.DOWNLOAD, AssuranceLevel.KYC_L1, now=now + 60)


def test_token_rejects_any_pii_fields() -> None:
    iap = LocalEd25519IAP("regulated-iap-us", "key-2026", KeyPair.generate())
    tok = iap.issue_token("opaque-id")
    bad_payload = tok.to_dict()
    bad_payload["email"] = "person@example.org"
    with pytest.raises(ValueError, match="forbidden PII"):
        ComplianceAttestationToken.from_dict(bad_payload)


def test_receipt_ledger_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    ledger_path = tmp_path / "receipts.jsonl"
    ledger = ReceiptLedger(ledger_path)
    iap = LocalEd25519IAP("iap-1", "k1", KeyPair.generate())
    tok = iap.issue_token("opaque-subject")

    ledger.append(
        action=TransferAction.DOWNLOAD,
        model_id="lab/frontier-120b",
        merkle_root="a" * 64,
        policy_id="trace-act-hr11301-2026-12",
        tier=ComplianceTier.COVERED,
        outcome="allowed_attested",
        token=tok,
    )
    ledger.append(
        action=TransferAction.DOWNLOAD,
        model_id="lab/frontier-120b",
        merkle_root="a" * 64,
        policy_id="trace-act-hr11301-2026-12",
        tier=ComplianceTier.COVERED,
        outcome="denied_missing_attestation",
    )

    ok, msg = ledger.verify_chain()
    assert ok is True
    assert "Verified 2 receipts" in msg

    # Ensure zero PII string leaked into ledger file
    raw = ledger_path.read_text(encoding="utf-8")
    assert "opaque-subject" not in raw

    # Tamper with ledger file and confirm hash chain catches it
    ledger_path.write_text(raw.replace("allowed_attested", "tampered_outcome"), encoding="utf-8")
    ok_after, msg_after = ledger.verify_chain()
    assert ok_after is False
    assert "tampered" in msg_after.lower()
