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

from hidingface.attestation import (
    AttestationError,
    AttestationProvider,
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
    evaluate_manifest,
    evaluate_metadata,
    list_bundled_policies,
    load_policy,
)
from hidingface.security import SecurityError, inspect_weight_file_safety
from hidingface.store import DEFAULT_CHUNK_SIZE, ModelStore, default_data_dir
from hidingface.swarm import ComplianceDeniedError, PullReport, SwarmClient, SwarmError, SwarmNode
from hidingface.types import (
    PROTOCOL_VERSION,
    AssuranceLevel,
    ComplianceAttestationToken,
    ComplianceReceipt,
    ComplianceTier,
    ErrorCode,
    ModelManifest,
    ModelMetadata,
    PolicyDecision,
    TransferAction,
)

__version__ = "0.3.0"

__all__ = [
    "__version__",
    "PROTOCOL_VERSION",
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
    "PricingSchedule",
    "PullReport",
    "ReceiptLedger",
    "SecurityError",
    "SignedVoucherVerifier",
    "SpentPaymentStore",
    "SwarmClient",
    "SwarmError",
    "SwarmNode",
    "TransferAction",
    "TrustedIssuerKey",
    "TrustedIssuerRegistry",
    "compute_merkle_root",
    "create_blinded_commitment",
    "create_onchain_tx_proof",
    "create_signed_voucher_proof",
    "decode_token_header",
    "default_data_dir",
    "encode_token_header",
    "evaluate_manifest",
    "evaluate_metadata",
    "generate_merkle_proof",
    "infer",
    "inspect_weight_file_safety",
    "issue_invoice",
    "list_bundled_policies",
    "load_policy",
    "publish",
    "pull",
    "validate_evm_address",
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
