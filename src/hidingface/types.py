"""Core immutable domain types for Hiding Face.

Enforces parse-don't-validate boundaries so unverified manifests, raw
paths, and malformed tokens cannot propagate past the edge.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

PROTOCOL_VERSION = "1"
SUPPORTED_SCHEMA_MAJOR = 1


class UnsupportedSchemaError(ValueError):
    """Raised fail-closed when a manifest or envelope uses an incompatible schema major version."""


def validate_schema_version(schema_version: str) -> str:
    cleaned = str(schema_version).strip()
    parts = cleaned.split(".")
    if not parts or not parts[0].isdigit():
        raise UnsupportedSchemaError(f"Malformed schema_version '{schema_version}'.")
    major = int(parts[0])
    if major != SUPPORTED_SCHEMA_MAJOR:
        raise UnsupportedSchemaError(
            f"Unsupported schema_version '{schema_version}': supported major version is {SUPPORTED_SCHEMA_MAJOR}."
        )
    if len(parts) > 2 or (len(parts) == 2 and not parts[1].isdigit()):
        raise UnsupportedSchemaError(f"Malformed schema_version '{schema_version}'.")
    return cleaned


class ErrorCode(StrEnum):
    """Stable machine-readable wire error codes across Hiding Face v1."""

    COMPLIANCE_ATTESTATION_REQUIRED = "COMPLIANCE_ATTESTATION_REQUIRED"
    ATTESTATION_INVALID = "ATTESTATION_INVALID"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    PAYMENT_REQUIRED = "PAYMENT_REQUIRED"
    PAYMENT_INVALID = "PAYMENT_INVALID"
    MANIFEST_NOT_FOUND = "MANIFEST_NOT_FOUND"
    MODEL_NOT_FOUND = "MODEL_NOT_FOUND"
    CHUNK_NOT_IN_MANIFEST = "CHUNK_NOT_IN_MANIFEST"
    CHUNK_MISSING = "CHUNK_MISSING"
    INVALID_REQUEST = "INVALID_REQUEST"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    UNSUPPORTED_ALGORITHM = "UNSUPPORTED_ALGORITHM"
    UNSUPPORTED_SCHEMA = "UNSUPPORTED_SCHEMA"
    REVOKED = "REVOKED"
    SPY_BOT_BLOCKED = "SPY_BOT_BLOCKED"
    POW_CHALLENGE_REQUIRED = "POW_CHALLENGE_REQUIRED"
    LEECH_THROTTLED = "LEECH_THROTTLED"
    NODE_PAUSED = "NODE_PAUSED"
    ENCRYPTION_REQUIRED = "ENCRYPTION_REQUIRED"
    ROUTE_NOT_FOUND = "ROUTE_NOT_FOUND"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class ComplianceTier(StrEnum):
    OPEN = "open"
    COVERED = "covered"
    BLOCKED = "blocked"


class TransferAction(StrEnum):
    UPLOAD = "upload"
    DOWNLOAD = "download"


class AssuranceLevel(StrEnum):
    NONE = "none"
    KYC_L1 = "kyc_l1"
    KYC_L2 = "kyc_l2"
    INSTITUTIONAL = "institutional"

    @property
    def rank(self) -> int:
        return {
            AssuranceLevel.NONE: 0,
            AssuranceLevel.KYC_L1: 1,
            AssuranceLevel.KYC_L2: 2,
            AssuranceLevel.INSTITUTIONAL: 3,
        }[self]


@dataclass(frozen=True)
class ChunkRef:
    index: int
    sha256: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        return {"index": self.index, "sha256": self.sha256, "size": self.size}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ChunkRef:
        index = int(data["index"])
        sha256 = str(data["sha256"]).lower()
        size = int(data["size"])
        if index < 0 or size < 0 or len(sha256) != 64:
            raise ValueError(f"Invalid ChunkRef: index={index}, size={size}")
        int(sha256, 16)
        return cls(index=index, sha256=sha256, size=size)


@dataclass(frozen=True)
class FileEntry:
    path: str
    size: int
    sha256: str
    chunks: tuple[ChunkRef, ...]
    format_safe: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "format_safe": self.format_safe,
            "chunks": [c.to_dict() for c in self.chunks],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FileEntry:
        return cls(
            path=str(data["path"]),
            size=int(data["size"]),
            sha256=str(data["sha256"]).lower(),
            format_safe=bool(data.get("format_safe", True)),
            chunks=tuple(ChunkRef.from_dict(c) for c in data["chunks"]),
        )


@dataclass(frozen=True)
class ModelMetadata:
    model_id: str
    version: str
    license: str
    origin_country: str
    parameters_billions: float | None = None
    training_flops_exponent: float | None = None
    categories: tuple[str, ...] = ()
    description: str = ""
    publisher_fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "version": self.version,
            "license": self.license,
            "origin_country": self.origin_country.upper(),
            "parameters_billions": self.parameters_billions,
            "training_flops_exponent": self.training_flops_exponent,
            "categories": list(self.categories),
            "description": self.description,
            "publisher_fingerprint": self.publisher_fingerprint,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ModelMetadata:
        params = data.get("parameters_billions")
        flops = data.get("training_flops_exponent")
        return cls(
            model_id=str(data["model_id"]).strip(),
            version=str(data.get("version", "1.0.0")).strip(),
            license=str(data.get("license", "UNKNOWN")).strip(),
            origin_country=str(data.get("origin_country", "")).strip().upper(),
            parameters_billions=None if params is None else float(params),
            training_flops_exponent=None if flops is None else float(flops),
            categories=tuple(str(c).strip().lower() for c in data.get("categories", ())),
            description=str(data.get("description", "")).strip(),
            publisher_fingerprint=str(data.get("publisher_fingerprint", "")).strip(),
        )


@dataclass(frozen=True)
class ModelManifest:
    schema_version: str
    metadata: ModelMetadata
    chunk_size: int
    merkle_root: str
    files: tuple[FileEntry, ...]
    created_at: int
    publisher_public_key: str = ""
    signature: str = ""
    hash_alg: str = "sha256"
    sig_alg: str = "ed25519"

    @property
    def total_bytes(self) -> int:
        return sum(f.size for f in self.files)

    @property
    def total_chunks(self) -> int:
        return sum(len(f.chunks) for f in self.files)

    def signable_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "metadata": self.metadata.to_dict(),
            "chunk_size": self.chunk_size,
            "merkle_root": self.merkle_root,
            "files": [f.to_dict() for f in self.files],
            "created_at": self.created_at,
            "publisher_public_key": self.publisher_public_key,
        }
        if self.hash_alg != "sha256":
            payload["hash_alg"] = self.hash_alg
        if self.sig_alg != "ed25519":
            payload["sig_alg"] = self.sig_alg
        return payload

    def to_dict(self) -> dict[str, Any]:
        payload = self.signable_payload()
        payload["signature"] = self.signature
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ModelManifest:
        schema_ver = validate_schema_version(str(data.get("schema_version", "1.0")))
        return cls(
            schema_version=schema_ver,
            metadata=ModelMetadata.from_dict(data["metadata"]),
            chunk_size=int(data["chunk_size"]),
            merkle_root=str(data["merkle_root"]).lower(),
            files=tuple(FileEntry.from_dict(f) for f in data["files"]),
            created_at=int(data["created_at"]),
            publisher_public_key=str(data.get("publisher_public_key", "")),
            signature=str(data.get("signature", "")),
            hash_alg=str(data.get("hash_alg", "sha256")).strip().lower(),
            sig_alg=str(data.get("sig_alg", "ed25519")).strip().lower(),
        )


@dataclass(frozen=True)
class PolicyDecision:
    tier: ComplianceTier
    attestation_required: bool
    allowed: bool
    policy_id: str
    reasons: tuple[str, ...] = field(default_factory=tuple)
    minimum_assurance: AssuranceLevel = AssuranceLevel.NONE

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier.value,
            "attestation_required": self.attestation_required,
            "allowed": self.allowed,
            "policy_id": self.policy_id,
            "reasons": list(self.reasons),
            "minimum_assurance": self.minimum_assurance.value,
        }


@dataclass(frozen=True)
class ComplianceAttestationToken:
    """Zero-PII cryptographic compliance attestation signed by a trusted IAP.

    Never carries real names, emails, IP addresses, or government ID numbers.
    Only carries an opaque single-use blinded commitment + issuer signature.
    """

    token_id: str
    issuer_id: str
    key_id: str
    assurance_level: AssuranceLevel
    jurisdiction_cleared: bool
    subject_commitment: str
    scopes: tuple[TransferAction, ...]
    issued_at: int
    expires_at: int
    signature: str = ""
    sig_alg: str = "ed25519"

    def signable_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "token_id": self.token_id,
            "issuer_id": self.issuer_id,
            "key_id": self.key_id,
            "assurance_level": self.assurance_level.value,
            "jurisdiction_cleared": self.jurisdiction_cleared,
            "subject_commitment": self.subject_commitment,
            "scopes": [s.value for s in self.scopes],
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }
        if self.sig_alg != "ed25519":
            payload["sig_alg"] = self.sig_alg
        return payload

    def to_dict(self) -> dict[str, Any]:
        payload = self.signable_payload()
        payload["signature"] = self.signature
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComplianceAttestationToken:
        forbidden_pii_keys = {
            "name",
            "full_name",
            "first_name",
            "last_name",
            "email",
            "phone",
            "ssn",
            "passport",
            "address",
            "dob",
            "date_of_birth",
            "ip",
            "ip_address",
            "government_id",
        }
        present_pii = forbidden_pii_keys.intersection({str(k).lower() for k in data.keys()})
        if present_pii:
            raise ValueError(
                f"Attestation token rejected: forbidden PII fields present ({sorted(present_pii)})"
            )
        return cls(
            token_id=str(data["token_id"]),
            issuer_id=str(data["issuer_id"]),
            key_id=str(data["key_id"]),
            assurance_level=AssuranceLevel(str(data["assurance_level"])),
            jurisdiction_cleared=bool(data["jurisdiction_cleared"]),
            subject_commitment=str(data["subject_commitment"]).lower(),
            scopes=tuple(TransferAction(str(s)) for s in data["scopes"]),
            issued_at=int(data["issued_at"]),
            expires_at=int(data["expires_at"]),
            signature=str(data.get("signature", "")),
            sig_alg=str(data.get("sig_alg", "ed25519")).strip().lower(),
        )


@dataclass(frozen=True)
class ComplianceReceipt:
    receipt_id: str
    timestamp: int
    action: TransferAction
    model_id: str
    merkle_root: str
    policy_id: str
    tier: ComplianceTier
    outcome: str
    token_id: str | None
    issuer_id: str | None
    subject_commitment: str | None
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "timestamp": self.timestamp,
            "action": self.action.value,
            "model_id": self.model_id,
            "merkle_root": self.merkle_root,
            "policy_id": self.policy_id,
            "tier": self.tier.value,
            "outcome": self.outcome,
            "token_id": self.token_id,
            "issuer_id": self.issuer_id,
            "subject_commitment": self.subject_commitment,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComplianceReceipt:
        return cls(
            receipt_id=str(data["receipt_id"]),
            timestamp=int(data["timestamp"]),
            action=TransferAction(str(data["action"])),
            model_id=str(data["model_id"]),
            merkle_root=str(data["merkle_root"]),
            policy_id=str(data["policy_id"]),
            tier=ComplianceTier(str(data["tier"])),
            outcome=str(data["outcome"]),
            token_id=data.get("token_id"),
            issuer_id=data.get("issuer_id"),
            subject_commitment=data.get("subject_commitment"),
            prev_hash=str(data["prev_hash"]),
            entry_hash=str(data["entry_hash"]),
        )
