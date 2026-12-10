"""Zero-PII cryptographic compliance attestations and tamper-evident receipts.

Decouples regulated KYC verification from model hosting and peer-to-peer
distribution:
- An external Identity Attestation Provider (IAP) verifies identity off-network.
- The IAP issues a short-lived Ed25519-signed ComplianceAttestationToken (CAT)
  carrying only a salted, unlinkable subject commitment (never real names,
  emails, ID numbers, or IP addresses).
- Peers verify the CAT offline in microseconds and record an opaque hash-chained
  receipt containing zero PII.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from hidingface._io import append_jsonl_durable, atomic_write_text, file_lock
from hidingface.crypto import (
    KeyPair,
    canonical_json_bytes,
    create_blinded_commitment,
    sha256_hex,
    sign_payload,
    verify_payload,
)
from hidingface.types import (
    AssuranceLevel,
    ComplianceAttestationToken,
    ComplianceReceipt,
    ComplianceTier,
    TransferAction,
)

GENESIS_HASH = "0" * 64
MAX_CLOCK_SKEW_SECONDS = 120


class AttestationError(ValueError):
    """Raised when a compliance attestation fails verification."""


class AttestationProvider(Protocol):
    """Pluggable seam for external OIDC/eID/KYC Identity Attestation Providers."""

    issuer_id: str
    key_id: str

    def issue_token(
        self,
        subject_secret: str,
        scopes: tuple[TransferAction, ...],
        assurance_level: AssuranceLevel,
        jurisdiction_cleared: bool,
        ttl_seconds: int,
    ) -> ComplianceAttestationToken: ...


@dataclass(frozen=True)
class TrustedIssuerKey:
    issuer_id: str
    key_id: str
    public_key_b64: str
    description: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "issuer_id": self.issuer_id,
            "key_id": self.key_id,
            "public_key_b64": self.public_key_b64,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> TrustedIssuerKey:
        return cls(
            issuer_id=str(data["issuer_id"]),
            key_id=str(data["key_id"]),
            public_key_b64=str(data["public_key_b64"]),
            description=str(data.get("description", "")),
        )


class TrustedIssuerRegistry:
    """Stores public keys of regulated Identity Attestation Providers (IAPs)."""

    def __init__(self, keys: list[TrustedIssuerKey] | None = None) -> None:
        self._keys: dict[tuple[str, str], TrustedIssuerKey] = {}
        for item in keys or []:
            self.add_key(item)

    def add_key(self, key: TrustedIssuerKey) -> None:
        self._keys[(key.issuer_id, key.key_id)] = key

    def remove_key(self, issuer_id: str, key_id: str) -> bool:
        return self._keys.pop((issuer_id, key_id), None) is not None

    def get_public_key(self, issuer_id: str, key_id: str) -> str | None:
        entry = self._keys.get((issuer_id, key_id))
        return entry.public_key_b64 if entry else None

    def list_keys(self) -> list[TrustedIssuerKey]:
        return sorted(self._keys.values(), key=lambda k: (k.issuer_id, k.key_id))

    def save(self, path: Path) -> None:
        payload = {"trusted_issuers": [k.to_dict() for k in self.list_keys()]}
        with file_lock(path):
            atomic_write_text(path, json.dumps(payload, indent=2) + "\n")

    @classmethod
    def load(cls, path: Path) -> TrustedIssuerRegistry:
        if not path.is_file():
            return cls()
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls([TrustedIssuerKey.from_dict(x) for x in data.get("trusted_issuers", [])])


class LocalEd25519IAP:
    """Reference Ed25519 Identity Attestation Provider for local testing and org deployments."""

    def __init__(self, issuer_id: str, key_id: str, keypair: KeyPair) -> None:
        self.issuer_id = issuer_id
        self.key_id = key_id
        self.keypair = keypair

    @property
    def trusted_key(self) -> TrustedIssuerKey:
        return TrustedIssuerKey(
            issuer_id=self.issuer_id,
            key_id=self.key_id,
            public_key_b64=self.keypair.public_key_b64,
            description="Ed25519 Identity Attestation Provider",
        )

    def issue_token(
        self,
        subject_secret: str,
        scopes: tuple[TransferAction, ...] = (TransferAction.DOWNLOAD, TransferAction.UPLOAD),
        assurance_level: AssuranceLevel = AssuranceLevel.KYC_L1,
        jurisdiction_cleared: bool = True,
        ttl_seconds: int = 3600,
        now: int | None = None,
    ) -> ComplianceAttestationToken:
        if ttl_seconds <= 0:
            raise ValueError("Attestation TTL must be positive.")
        issued_at = int(time.time()) if now is None else int(now)
        commitment, _salt = create_blinded_commitment(subject_secret)
        unsigned = ComplianceAttestationToken(
            token_id=f"cat_{secrets.token_hex(16)}",
            issuer_id=self.issuer_id,
            key_id=self.key_id,
            assurance_level=assurance_level,
            jurisdiction_cleared=jurisdiction_cleared,
            subject_commitment=commitment,
            scopes=tuple(scopes),
            issued_at=issued_at,
            expires_at=issued_at + ttl_seconds,
            signature="",
        )
        sig = sign_payload(unsigned.signable_payload(), self.keypair.private_key_b64)
        return ComplianceAttestationToken(
            token_id=unsigned.token_id,
            issuer_id=unsigned.issuer_id,
            key_id=unsigned.key_id,
            assurance_level=unsigned.assurance_level,
            jurisdiction_cleared=unsigned.jurisdiction_cleared,
            subject_commitment=unsigned.subject_commitment,
            scopes=unsigned.scopes,
            issued_at=unsigned.issued_at,
            expires_at=unsigned.expires_at,
            signature=sig,
        )


def encode_token_header(token: ComplianceAttestationToken) -> str:
    raw = canonical_json_bytes(token.to_dict())
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_token_header(header_value: str) -> ComplianceAttestationToken:
    try:
        raw = base64.urlsafe_b64decode(header_value.encode("ascii"))
        if len(raw) > 8192:
            raise AttestationError("Attestation header exceeds 8 KiB limit.")
        data = json.loads(raw.decode("utf-8"))
        return ComplianceAttestationToken.from_dict(data)
    except AttestationError:
        raise
    except Exception as exc:
        raise AttestationError(f"Malformed attestation token header: {exc}") from exc


def verify_attestation_token(
    token: ComplianceAttestationToken,
    registry: TrustedIssuerRegistry,
    required_action: TransferAction,
    minimum_assurance: AssuranceLevel,
    max_ttl_seconds: int = 86400,
    now: int | None = None,
) -> None:
    """Fail-closed verification of a zero-PII ComplianceAttestationToken."""
    current = int(time.time()) if now is None else int(now)

    pub_key = registry.get_public_key(token.issuer_id, token.key_id)
    if not pub_key:
        raise AttestationError(
            f"Attestation issuer '{token.issuer_id}' (key '{token.key_id}') is not in the trusted issuer registry."
        )

    if not verify_payload(token.signable_payload(), token.signature, pub_key):
        raise AttestationError("Attestation Ed25519 signature verification failed.")

    if not token.jurisdiction_cleared:
        raise AttestationError("Attestation token indicates jurisdiction clearance was not granted.")

    if required_action not in token.scopes:
        raise AttestationError(
            f"Attestation token scope {[s.value for s in token.scopes]} does not cover action '{required_action.value}'."
        )

    if token.assurance_level.rank < minimum_assurance.rank:
        raise AttestationError(
            f"Attestation assurance '{token.assurance_level.value}' is below required '{minimum_assurance.value}'."
        )

    if token.issued_at > current + MAX_CLOCK_SKEW_SECONDS:
        raise AttestationError("Attestation token issued_at timestamp is in the future.")

    if token.expires_at <= current:
        raise AttestationError("Attestation token has expired.")

    if (token.expires_at - token.issued_at) > max_ttl_seconds:
        raise AttestationError(
            f"Attestation token lifetime ({token.expires_at - token.issued_at}s) exceeds policy maximum ({max_ttl_seconds}s)."
        )

    if len(token.subject_commitment) != 64:
        raise AttestationError("Attestation subject_commitment must be a 64-char hex digest.")
    try:
        int(token.subject_commitment, 16)
    except ValueError as exc:
        raise AttestationError("Attestation subject_commitment is not valid hex.") from exc


class ReceiptLedger:
    """Append-only, hash-chained compliance receipt ledger with zero PII."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _read_all_raw(self) -> list[ComplianceReceipt]:
        if not self.path.is_file():
            return []
        receipts: list[ComplianceReceipt] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            receipts.append(ComplianceReceipt.from_dict(json.loads(line)))
        return receipts

    def list_receipts(self, limit: int | None = None) -> list[ComplianceReceipt]:
        items = self._read_all_raw()
        if limit is not None and limit > 0:
            return items[-limit:]
        return items

    @staticmethod
    def _compute_entry_hash(body: dict[str, object]) -> str:
        return sha256_hex(canonical_json_bytes(body))

    def append(
        self,
        action: TransferAction,
        model_id: str,
        merkle_root: str,
        policy_id: str,
        tier: ComplianceTier,
        outcome: str,
        token: ComplianceAttestationToken | None = None,
        now: int | None = None,
    ) -> ComplianceReceipt:
        with file_lock(self.path):
            existing = self._read_all_raw()
            prev_hash = existing[-1].entry_hash if existing else GENESIS_HASH
            ts = int(time.time()) if now is None else int(now)
            receipt_id = f"rcpt_{secrets.token_hex(12)}"
            body = {
                "receipt_id": receipt_id,
                "timestamp": ts,
                "action": action.value,
                "model_id": model_id,
                "merkle_root": merkle_root,
                "policy_id": policy_id,
                "tier": tier.value,
                "outcome": outcome,
                "token_id": token.token_id if token else None,
                "issuer_id": token.issuer_id if token else None,
                "subject_commitment": token.subject_commitment if token else None,
                "prev_hash": prev_hash,
            }
            entry_hash = self._compute_entry_hash(body)
            receipt = ComplianceReceipt(
                receipt_id=receipt_id,
                timestamp=ts,
                action=action,
                model_id=model_id,
                merkle_root=merkle_root,
                policy_id=policy_id,
                tier=tier,
                outcome=outcome,
                token_id=token.token_id if token else None,
                issuer_id=token.issuer_id if token else None,
                subject_commitment=token.subject_commitment if token else None,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            append_jsonl_durable(self.path, receipt.to_dict())
            return receipt

    def verify_chain(self) -> tuple[bool, str]:
        receipts = self._read_all_raw()
        expected_prev = GENESIS_HASH
        for idx, rcpt in enumerate(receipts):
            if rcpt.prev_hash != expected_prev:
                return False, f"Hash chain broken at receipt {idx} ({rcpt.receipt_id}): prev_hash mismatch."
            body = rcpt.to_dict()
            claimed = str(body.pop("entry_hash"))
            actual = self._compute_entry_hash(body)
            if claimed != actual:
                return False, f"Receipt {idx} ({rcpt.receipt_id}) was tampered: entry_hash mismatch."
            expected_prev = actual
        return True, f"Verified {len(receipts)} receipts with intact hash chain."
