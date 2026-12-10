"""Hiding Face: Extensible P2P model distribution and crypto-paid inference framework.

Provides clean, pluggable Python seams for:
- Content-addressed SHA-256 Merkle model packing and P2P swarm transfer
- Adaptive TRACE Act (H.R. 11301) declarative compliance policies
- Zero-PII Ed25519 Compliance Attestation Tokens and hash-chained receipts
- Direct peer-to-peer model inference with HTTP 402 EVM crypto settlement
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Callable

from hidingface.amorphous import AmorphousAuditResult, AmorphousSecurityGate
from hidingface.attestation import (
    AttestationError,
    AttestationProvider,
    LocalEd25519IAP,
    ReceiptLedger,
    RevocationList,
    TrustedIssuerKey,
    TrustedIssuerRegistry,
    decode_token_header,
    encode_token_header,
    verify_attestation_token,
)
from hidingface.crypto import (
    DEFAULT_HASH_ALG,
    DEFAULT_SIG_ALG,
    HYBRID_PQ_SIG_ALG,
    PQ_SIG_ALG,
    KeyPair,
    UnsupportedAlgorithmError,
    compute_merkle_root,
    create_blinded_commitment,
    generate_merkle_proof,
    hash_hex,
    new_hasher,
    post_quantum_native_available,
    register_signature_algorithm,
    supported_hash_algorithms,
    supported_signature_algorithms,
    unregister_signature_algorithm,
    verify_merkle_proof,
)
from hidingface.inference import (
    EchoTestBackend,
    InferenceBackend,
    InferenceClient,
    InferenceNode,
    InferenceRequest,
    InferenceResponse,
    OpenAICompatibleBackend,
    PaymentRequiredError,
)
from hidingface.payments import (
    DEFAULT_USDC_CONTRACTS,
    CryptoPaymentProof,
    EvmJsonRpcVerifier,
    InferenceInvoice,
    PaymentError,
    PaymentVerifier,
    PricingSchedule,
    SignedVoucherVerifier,
    SpentPaymentStore,
    create_onchain_tx_proof,
    create_signed_voucher_proof,
    issue_invoice,
    validate_evm_address,
)
from hidingface.policy import (
    DEFAULT_POLICY_NAME,
    PolicyRulepack,
    PolicySignatureError,
    compose_policies,
    evaluate_manifest,
    evaluate_metadata,
    list_bundled_policies,
    load_policies,
    load_policy,
    load_signed_policy,
    sign_policy_dict,
    verify_policy_signature,
)
from hidingface.reputation import (
    LeaderboardEntry,
    MaskRotationCertificate,
    PseudonymLeaderboard,
    ReputationError,
    SeederIdentity,
    SeederMaskProof,
    TrustNotary,
    change_mask,
    create_seeder_mask_proof,
    quantize_trust_score,
    trust_tier_badge,
)
from hidingface.scanner import BehavioralTrojanProbe, MalwareScanReport, TrojanProbeReport, scan_artifact_deep
from hidingface.security import SecurityError, inspect_weight_file_safety, validate_digest_hex
from hidingface.sentinel import AntiSpySentinel, SentinelVerdict, solve_pow_challenge, verify_pow_solution
from hidingface.store import DEFAULT_CHUNK_SIZE, ModelStore, default_data_dir
from hidingface.swarm import ComplianceDeniedError, PullReport, SwarmClient, SwarmError, SwarmNode
from hidingface.training import PublishCheckpointResult, TrainingProvenance, TrainingPublisher
from hidingface.types import (
    PROTOCOL_VERSION,
    SUPPORTED_SCHEMA_MAJOR,
    AssuranceLevel,
    ComplianceAttestationToken,
    ComplianceReceipt,
    ComplianceTier,
    ErrorCode,
    ModelManifest,
    ModelMetadata,
    PolicyDecision,
    TransferAction,
    UnsupportedSchemaError,
    validate_schema_version,
)

__version__ = "0.4.0"

__all__ = [
    "__version__",
    "AmorphousAuditResult",
    "AmorphousSecurityGate",
    "AntiSpySentinel",
    "BehavioralTrojanProbe",
    "DEFAULT_HASH_ALG",
    "DEFAULT_SIG_ALG",
    "HYBRID_PQ_SIG_ALG",
    "LeaderboardEntry",
    "MalwareScanReport",
    "MaskRotationCertificate",
    "PQ_SIG_ALG",
    "PROTOCOL_VERSION",
    "PseudonymLeaderboard",
    "PublishCheckpointResult",
    "ReputationError",
    "SUPPORTED_SCHEMA_MAJOR",
    "SeederIdentity",
    "SeederMaskProof",
    "SentinelVerdict",
    "TrainingProvenance",
    "TrainingPublisher",
    "TrojanProbeReport",
    "TrustNotary",
    "AssuranceLevel",
    "AttestationError",
    "AttestationProvider",
    "ComplianceAttestationToken",
    "ComplianceDeniedError",
    "ComplianceReceipt",
    "ComplianceTier",
    "CryptoPaymentProof",
    "DEFAULT_CHUNK_SIZE",
    "DEFAULT_POLICY_NAME",
    "DEFAULT_USDC_CONTRACTS",
    "EchoTestBackend",
    "ErrorCode",
    "EvmJsonRpcVerifier",
    "InferenceBackend",
    "InferenceClient",
    "InferenceInvoice",
    "InferenceNode",
    "InferenceRequest",
    "InferenceResponse",
    "KeyPair",
    "LocalEd25519IAP",
    "ModelManifest",
    "ModelMetadata",
    "ModelStore",
    "OpenAICompatibleBackend",
    "PaymentError",
    "PaymentRequiredError",
    "PaymentVerifier",
    "PolicyDecision",
    "PolicyRulepack",
    "PolicySignatureError",
    "PricingSchedule",
    "PullReport",
    "ReceiptLedger",
    "RevocationList",
    "SecurityError",
    "SignedVoucherVerifier",
    "SpentPaymentStore",
    "SwarmClient",
    "SwarmError",
    "SwarmNode",
    "TransferAction",
    "TrustedIssuerKey",
    "TrustedIssuerRegistry",
    "UnsupportedAlgorithmError",
    "UnsupportedSchemaError",
    "change_mask",
    "compose_policies",
    "compute_merkle_root",
    "create_blinded_commitment",
    "create_onchain_tx_proof",
    "create_seeder_mask_proof",
    "create_signed_voucher_proof",
    "decode_token_header",
    "default_data_dir",
    "encode_token_header",
    "evaluate_manifest",
    "evaluate_metadata",
    "generate_merkle_proof",
    "hash_hex",
    "infer",
    "inspect_weight_file_safety",
    "issue_invoice",
    "list_bundled_policies",
    "load_policies",
    "load_policy",
    "load_signed_policy",
    "new_hasher",
    "post_quantum_native_available",
    "publish",
    "pull",
    "quantize_trust_score",
    "register_signature_algorithm",
    "scan_artifact_deep",
    "sign_policy_dict",
    "solve_pow_challenge",
    "supported_hash_algorithms",
    "supported_signature_algorithms",
    "trust_tier_badge",
    "unregister_signature_algorithm",
    "validate_digest_hex",
    "validate_evm_address",
    "validate_schema_version",
    "verify",
    "verify_attestation_token",
    "verify_merkle_proof",
    "verify_policy_signature",
    "verify_pow_solution",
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


def infer(
    provider_url: str,
    model_id: str,
    prompt: str,
    max_tokens: int = 256,
    temperature: float = 0.2,
    system_prompt: str = "",
    attestation: ComplianceAttestationToken | None = None,
    payment_proof: CryptoPaymentProof | None = None,
    payment_callback: Callable[[InferenceInvoice], CryptoPaymentProof] | None = None,
    proxy_url: str | None = None,
) -> InferenceResponse:
    """Run P2P inference against a provider peer with optional crypto settlement."""
    client = InferenceClient(proxy_url=proxy_url)
    req = InferenceRequest(
        model_id=model_id,
        prompt=prompt,
        max_tokens=max_tokens,
        temperature=temperature,
        system_prompt=system_prompt,
    )
    return asyncio.run(
        client.infer(
            provider_url=provider_url,
            request=req,
            attestation=attestation,
            payment_proof=payment_proof,
            payment_callback=payment_callback,
        )
    )


def verify(ref: str, data_dir: Path | None = None) -> tuple[bool, list[str]]:
    """Verify a locally stored model manifest, publisher signature, Merkle root, and chunks."""
    store = ModelStore(data_dir)
    manifest = store.get_manifest(ref)
    return store.verify_manifest(manifest, check_chunks_present=True)
