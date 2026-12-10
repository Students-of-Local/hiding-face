"""Hiding Face: Decentralized, TRACE-compliant AI model distribution framework.

Drop-in Python SDK for publishing, verifying, classifying, and pulling AI
models over peer-to-peer content-addressed swarms with zero PII on peers.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from hidingface.attestation import (
    AttestationError,
    LocalEd25519IAP,
    ReceiptLedger,
    TrustedIssuerKey,
    TrustedIssuerRegistry,
    decode_token_header,
    encode_token_header,
    verify_attestation_token,
)
from hidingface.crypto import (
    KeyPair,
    compute_merkle_root,
    create_blinded_commitment,
    generate_merkle_proof,
    verify_merkle_proof,
)
from hidingface.policy import (
    DEFAULT_POLICY_NAME,
    PolicyRulepack,
    evaluate_manifest,
    evaluate_metadata,
    list_bundled_policies,
    load_policy,
)
from hidingface.security import SecurityError, inspect_weight_file_safety
from hidingface.store import DEFAULT_CHUNK_SIZE, ModelStore, default_data_dir
from hidingface.swarm import ComplianceDeniedError, PullReport, SwarmClient, SwarmError, SwarmNode
from hidingface.types import (
    AssuranceLevel,
    ComplianceAttestationToken,
    ComplianceReceipt,
    ComplianceTier,
    ModelManifest,
    ModelMetadata,
    PolicyDecision,
    TransferAction,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AssuranceLevel",
    "AttestationError",
    "ComplianceAttestationToken",
    "ComplianceDeniedError",
    "ComplianceReceipt",
    "ComplianceTier",
    "DEFAULT_CHUNK_SIZE",
    "DEFAULT_POLICY_NAME",
    "KeyPair",
    "LocalEd25519IAP",
    "ModelManifest",
    "ModelMetadata",
    "ModelStore",
    "PolicyDecision",
    "PolicyRulepack",
    "PullReport",
    "ReceiptLedger",
    "SecurityError",
    "SwarmClient",
    "SwarmError",
    "SwarmNode",
    "TransferAction",
    "TrustedIssuerKey",
    "TrustedIssuerRegistry",
    "compute_merkle_root",
    "create_blinded_commitment",
    "decode_token_header",
    "default_data_dir",
    "encode_token_header",
    "evaluate_manifest",
    "evaluate_metadata",
    "generate_merkle_proof",
    "inspect_weight_file_safety",
    "list_bundled_policies",
    "load_policy",
    "publish",
    "pull",
    "verify",
    "verify_attestation_token",
    "verify_merkle_proof",
]


def publish(
    source_path: str | Path,
    model_id: str,
    origin_country: str,
    parameters_billions: float,
    license: str = "Apache-2.0",
    version: str = "1.0.0",
    categories: tuple[str, ...] = (),
    description: str = "",
    policy_ref: str | Path = DEFAULT_POLICY_NAME,
    data_dir: Path | None = None,
    signing_key: KeyPair | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> ModelManifest:
    """Pack, verify weight safety, and content-address a model into the local store."""
    store = ModelStore(data_dir)
    policy = load_policy(policy_ref)
    meta = ModelMetadata(
        model_id=model_id,
        version=version,
        license=license,
        origin_country=origin_country,
        parameters_billions=parameters_billions,
        categories=categories,
        description=description,
    )
    return store.pack_model(
        source_path=Path(source_path),
        metadata=meta,
        policy=policy,
        chunk_size=chunk_size,
        signing_key=signing_key,
    )


def pull(
    ref: str,
    peers: list[str],
    attestation: ComplianceAttestationToken | None = None,
    policy_ref: str | Path = DEFAULT_POLICY_NAME,
    data_dir: Path | None = None,
    output_dir: Path | None = None,
    proxy_url: str | None = None,
    concurrency: int = 4,
) -> PullReport:
    """Pull and verify a model from one or more P2P swarm peers."""
    store = ModelStore(data_dir)
    policy = load_policy(policy_ref)
    client = SwarmClient(store=store, policy=policy, proxy_url=proxy_url, concurrency=concurrency)
    return asyncio.run(
        client.pull_model(
            ref=ref,
            seed_peers=peers,
            attestation=attestation,
            output_dir=output_dir,
        )
    )


def verify(ref: str, data_dir: Path | None = None) -> tuple[bool, list[str]]:
    """Verify a locally stored model manifest, publisher signature, Merkle root, and chunks."""
    store = ModelStore(data_dir)
    manifest = store.get_manifest(ref)
    return store.verify_manifest(manifest, check_chunks_present=True)
