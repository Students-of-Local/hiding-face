"""Decentralized EVM crypto payment protocol (HTTP 402) for P2P inference.

Supports direct peer-to-peer payment without any middleman or custodian:
- Providers publish per-token pricing in ETH or ERC-20 (USDC) to their own EVM address.
- Providers issue Ed25519-signed invoices on HTTP 402 Payment Required.
- Verifiers validate either:
  1. On-chain EVM transactions via standard JSON-RPC (native ETH value transfer
     or ERC-20 Transfer(address,address,uint256) logs with confirmation checks).
  2. Instant off-chain Ed25519-signed micropayment vouchers for P2P channels.
- Append-only SpentPaymentStore blocks transaction and voucher replay attacks.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
import threading
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from hidingface._io import append_jsonl_durable, file_lock
from hidingface.crypto import (
    DEFAULT_SIG_ALG,
    KeyPair,
    UnsupportedAlgorithmError,
    canonical_json_bytes,
    sign_payload,
    verify_payload,
)
from hidingface.security import SecurityError, validate_peer_url

EVM_ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
TX_HASH_RE = re.compile(r"^0x[a-fA-F0-9]{64}$")

# keccak256("Transfer(address,address,uint256)")
ERC20_TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

# Canonical USDC token contracts on major EVM networks
DEFAULT_USDC_CONTRACTS: dict[int, str] = {
    1: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",      # Ethereum Mainnet
    8453: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",   # Base
    42161: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",  # Arbitrum One
    10: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",     # Optimism
    137: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",    # Polygon PoS
}

SUPPORTED_ASSETS = frozenset({"ETH", "USDC"})


class PaymentError(ValueError):
    """Raised when an invoice or crypto payment proof fails verification."""


def validate_evm_address(address: str) -> str:
    cleaned = address.strip()
    if not EVM_ADDRESS_RE.match(cleaned):
        raise SecurityError(f"EVM address rejected: '{address}' must be 0x followed by 40 hex characters.")
    return cleaned


def validate_tx_hash(tx_hash: str) -> str:
    cleaned = tx_hash.strip().lower()
    if not TX_HASH_RE.match(cleaned):
        raise SecurityError("Transaction hash rejected: expected 0x followed by 64 hex characters.")
    return cleaned


@dataclass(frozen=True)
class PricingSchedule:
    """Provider-defined crypto pricing for hosting P2P inference."""

    recipient_address: str
    asset: str = "USDC"
    chain_id: int = 8453
    price_per_1k_tokens_atomic: int = 0
    min_request_atomic: int = 0
    token_contract: str = ""
    invoice_ttl_seconds: int = 300

    def __post_init__(self) -> None:
        validate_evm_address(self.recipient_address)
        asset_up = self.asset.upper().strip()
        if asset_up not in SUPPORTED_ASSETS:
            raise ValueError(f"Unsupported asset '{self.asset}'; supported: {sorted(SUPPORTED_ASSETS)}.")
        if self.price_per_1k_tokens_atomic < 0 or self.min_request_atomic < 0:
            raise ValueError("Pricing amounts cannot be negative.")
        if self.token_contract:
            validate_evm_address(self.token_contract)

    @property
    def is_free(self) -> bool:
        return self.price_per_1k_tokens_atomic == 0 and self.min_request_atomic == 0

    @property
    def resolved_token_contract(self) -> str:
        if self.asset.upper() == "ETH":
            return ""
        if self.token_contract:
            return self.token_contract
        return DEFAULT_USDC_CONTRACTS.get(self.chain_id, "")

    def quote_amount_atomic(self, max_tokens: int) -> int:
        if max_tokens <= 0:
            raise ValueError("max_tokens must be positive.")
        scaled = (max_tokens * self.price_per_1k_tokens_atomic + 999) // 1000
        return max(self.min_request_atomic, scaled)

    def to_dict(self) -> dict[str, Any]:
        return {
            "recipient_address": self.recipient_address,
            "asset": self.asset.upper(),
            "chain_id": self.chain_id,
            "price_per_1k_tokens_atomic": self.price_per_1k_tokens_atomic,
            "min_request_atomic": self.min_request_atomic,
            "token_contract": self.resolved_token_contract,
            "invoice_ttl_seconds": self.invoice_ttl_seconds,
            "free": self.is_free,
        }


@dataclass(frozen=True)
class InferenceInvoice:
    """Ed25519-signed HTTP 402 quote bound to one model and token budget."""

    invoice_id: str
    model_id: str
    merkle_root: str
    max_tokens: int
    recipient_address: str
    asset: str
    chain_id: int
    amount_atomic: int
    token_contract: str
    issued_at: int
    expires_at: int
    provider_public_key: str
    signature: str = ""
    sig_alg: str = DEFAULT_SIG_ALG

    def signable_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "invoice_id": self.invoice_id,
            "model_id": self.model_id,
            "merkle_root": self.merkle_root,
            "max_tokens": self.max_tokens,
            "recipient_address": self.recipient_address,
            "asset": self.asset,
            "chain_id": self.chain_id,
            "amount_atomic": self.amount_atomic,
            "token_contract": self.token_contract,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "provider_public_key": self.provider_public_key,
        }
        if self.sig_alg != DEFAULT_SIG_ALG:
            payload["sig_alg"] = self.sig_alg
        return payload

    @property
    def eip681_uri(self) -> str:
        """Standard EIP-681 payment URI compatible with Rainbow, MetaMask, Rabby, and Coinbase Wallet."""
        if self.asset.upper() == "ETH":
            return f"ethereum:{self.recipient_address}@{self.chain_id}?value={self.amount_atomic}"
        if self.token_contract:
            return (
                f"ethereum:{self.token_contract}@{self.chain_id}/transfer"
                f"?address={self.recipient_address}&uint256={self.amount_atomic}"
            )
        return f"ethereum:{self.recipient_address}@{self.chain_id}?value={self.amount_atomic}"

    def to_dict(self) -> dict[str, Any]:
        payload = self.signable_payload()
        payload["signature"] = self.signature
        payload["eip681_uri"] = self.eip681_uri
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InferenceInvoice:
        return cls(
            invoice_id=str(data["invoice_id"]),
            model_id=str(data["model_id"]),
            merkle_root=str(data["merkle_root"]).lower(),
            max_tokens=int(data["max_tokens"]),
            recipient_address=validate_evm_address(str(data["recipient_address"])),
            asset=str(data["asset"]).upper(),
            chain_id=int(data["chain_id"]),
            amount_atomic=int(data["amount_atomic"]),
            token_contract=str(data.get("token_contract", "")),
            issued_at=int(data["issued_at"]),
            expires_at=int(data["expires_at"]),
            provider_public_key=str(data["provider_public_key"]),
            signature=str(data.get("signature", "")),
            sig_alg=str(data.get("sig_alg", DEFAULT_SIG_ALG)).strip().lower(),
        )


def issue_invoice(
    model_id: str,
    merkle_root: str,
    max_tokens: int,
    pricing: PricingSchedule,
    provider_key: KeyPair,
    now: int | None = None,
) -> InferenceInvoice:
    ts = int(time.time()) if now is None else int(now)
    unsigned = InferenceInvoice(
        invoice_id=f"inv_{secrets.token_hex(12)}",
        model_id=model_id,
        merkle_root=merkle_root.lower(),
        max_tokens=max_tokens,
        recipient_address=pricing.recipient_address,
        asset=pricing.asset.upper(),
        chain_id=pricing.chain_id,
        amount_atomic=pricing.quote_amount_atomic(max_tokens),
        token_contract=pricing.resolved_token_contract,
        issued_at=ts,
        expires_at=ts + pricing.invoice_ttl_seconds,
        provider_public_key=provider_key.public_key_b64,
        signature="",
        sig_alg=provider_key.sig_alg,
    )
    sig = sign_payload(unsigned.signable_payload(), provider_key.private_key_b64, sig_alg=provider_key.sig_alg)
    return InferenceInvoice(
        invoice_id=unsigned.invoice_id,
        model_id=unsigned.model_id,
        merkle_root=unsigned.merkle_root,
        max_tokens=unsigned.max_tokens,
        recipient_address=unsigned.recipient_address,
        asset=unsigned.asset,
        chain_id=unsigned.chain_id,
        amount_atomic=unsigned.amount_atomic,
        token_contract=unsigned.token_contract,
        issued_at=unsigned.issued_at,
        expires_at=unsigned.expires_at,
        provider_public_key=unsigned.provider_public_key,
        signature=sig,
        sig_alg=unsigned.sig_alg,
    )


def verify_invoice_signature(invoice: InferenceInvoice, expected_provider_pub: str, now: int | None = None) -> None:
    current = int(time.time()) if now is None else int(now)
    if invoice.provider_public_key != expected_provider_pub:
        raise PaymentError("Invoice was not issued by this provider node.")
    try:
        ok = verify_payload(invoice.signable_payload(), invoice.signature, expected_provider_pub, sig_alg=invoice.sig_alg)
    except UnsupportedAlgorithmError as exc:
        raise PaymentError(str(exc)) from exc
    if not ok:
        raise PaymentError(f"Invoice '{invoice.sig_alg}' signature verification failed.")
    if invoice.expires_at <= current:
        raise PaymentError("Invoice has expired; request a new quote.")


@dataclass(frozen=True)
class CryptoPaymentProof:
    """Zero-PII proof of payment sent in X-HF-Payment-Proof header."""

    invoice_id: str
    method: str  # "onchain_tx" or "signed_voucher"
    chain_id: int
    asset: str
    amount_atomic: int
    recipient_address: str
    tx_hash: str = ""
    voucher_id: str = ""
    payer_public_key: str = ""
    signature: str = ""
    sig_alg: str = DEFAULT_SIG_ALG

    @property
    def replay_key(self) -> str:
        if self.method == "onchain_tx":
            return f"tx:{self.chain_id}:{validate_tx_hash(self.tx_hash)}"
        if not self.voucher_id:
            raise PaymentError("Signed voucher proof requires a non-empty voucher_id.")
        return f"voucher:{self.voucher_id}"

    def signable_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "invoice_id": self.invoice_id,
            "method": self.method,
            "chain_id": self.chain_id,
            "asset": self.asset.upper(),
            "amount_atomic": self.amount_atomic,
            "recipient_address": self.recipient_address,
            "tx_hash": self.tx_hash,
            "voucher_id": self.voucher_id,
            "payer_public_key": self.payer_public_key,
        }
        if self.sig_alg != DEFAULT_SIG_ALG:
            payload["sig_alg"] = self.sig_alg
        return payload

    def to_dict(self) -> dict[str, Any]:
        payload = self.signable_payload()
        payload["signature"] = self.signature
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CryptoPaymentProof:
        method = str(data["method"]).strip()
        if method not in ("onchain_tx", "signed_voucher"):
            raise PaymentError(f"Unsupported payment proof method '{method}'.")
        return cls(
            invoice_id=str(data["invoice_id"]),
            method=method,
            chain_id=int(data["chain_id"]),
            asset=str(data["asset"]).upper(),
            amount_atomic=int(data["amount_atomic"]),
            recipient_address=validate_evm_address(str(data["recipient_address"])),
            tx_hash=str(data.get("tx_hash", "")),
            voucher_id=str(data.get("voucher_id", "")),
            payer_public_key=str(data.get("payer_public_key", "")),
            signature=str(data.get("signature", "")),
            sig_alg=str(data.get("sig_alg", DEFAULT_SIG_ALG)).strip().lower(),
        )


def create_signed_voucher_proof(invoice: InferenceInvoice, payer_key: KeyPair) -> CryptoPaymentProof:
    """Create an instant signed micropayment voucher bound to an invoice."""
    unsigned = CryptoPaymentProof(
        invoice_id=invoice.invoice_id,
        method="signed_voucher",
        chain_id=invoice.chain_id,
        asset=invoice.asset,
        amount_atomic=invoice.amount_atomic,
        recipient_address=invoice.recipient_address,
        voucher_id=f"vch_{secrets.token_hex(12)}",
        payer_public_key=payer_key.public_key_b64,
        signature="",
        sig_alg=payer_key.sig_alg,
    )
    sig = sign_payload(unsigned.signable_payload(), payer_key.private_key_b64, sig_alg=payer_key.sig_alg)
    return CryptoPaymentProof(
        invoice_id=unsigned.invoice_id,
        method=unsigned.method,
        chain_id=unsigned.chain_id,
        asset=unsigned.asset,
        amount_atomic=unsigned.amount_atomic,
        recipient_address=unsigned.recipient_address,
        voucher_id=unsigned.voucher_id,
        payer_public_key=unsigned.payer_public_key,
        signature=sig,
        sig_alg=unsigned.sig_alg,
    )


def create_onchain_tx_proof(invoice: InferenceInvoice, tx_hash: str) -> CryptoPaymentProof:
    return CryptoPaymentProof(
        invoice_id=invoice.invoice_id,
        method="onchain_tx",
        chain_id=invoice.chain_id,
        asset=invoice.asset,
        amount_atomic=invoice.amount_atomic,
        recipient_address=invoice.recipient_address,
        tx_hash=validate_tx_hash(tx_hash),
    )


def encode_payment_header(proof: CryptoPaymentProof) -> str:
    return base64.urlsafe_b64encode(canonical_json_bytes(proof.to_dict())).decode("ascii")


def decode_payment_header(header_value: str) -> CryptoPaymentProof:
    try:
        raw = base64.urlsafe_b64decode(header_value.encode("ascii"))
        if len(raw) > 16384:
            raise PaymentError("Payment proof header exceeds 16 KiB limit.")
        return CryptoPaymentProof.from_dict(json.loads(raw.decode("utf-8")))
    except PaymentError:
        raise
    except Exception as exc:
        raise PaymentError(f"Malformed payment proof header: {exc}") from exc


class SpentPaymentStore:
    """Thread-safe append-only replay protection preventing double-spending of tx hashes or vouchers."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seen: set[str] = set()
        if self.path.is_file():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    self._seen.add(json.loads(line)["replay_key"])

    def is_spent(self, replay_key: str) -> bool:
        with self._lock:
            return replay_key in self._seen

    def mark_spent(self, replay_key: str, invoice_id: str) -> None:
        with file_lock(self.path):
            with self._lock:
                # Re-read any entries appended by sibling processes before committing
                if self.path.is_file():
                    for line in self.path.read_text(encoding="utf-8").splitlines():
                        line = line.strip()
                        if line:
                            self._seen.add(json.loads(line)["replay_key"])
                if replay_key in self._seen:
                    raise PaymentError(f"Payment '{replay_key}' has already been redeemed (replay rejected).")
                self._seen.add(replay_key)
                entry = {"replay_key": replay_key, "invoice_id": invoice_id, "redeemed_at": int(time.time())}
                append_jsonl_durable(self.path, entry)


class PaymentVerifier(Protocol):
    """Pluggable seam for on-chain RPC, L2 rollups, or payment-channel verification."""

    def verify_payment(self, invoice: InferenceInvoice, proof: CryptoPaymentProof) -> None: ...


class SignedVoucherVerifier:
    """Offline Ed25519 micropayment voucher verifier for P2P payment channels."""

    def __init__(self, trusted_payer_pubkeys: set[str] | None = None, allow_any_valid_key: bool = False) -> None:
        self.trusted_payer_pubkeys = set(trusted_payer_pubkeys or set())
        self.allow_any_valid_key = allow_any_valid_key

    def verify_payment(self, invoice: InferenceInvoice, proof: CryptoPaymentProof) -> None:
        if proof.method != "signed_voucher":
            raise PaymentError("SignedVoucherVerifier only accepts 'signed_voucher' proofs.")
        if proof.invoice_id != invoice.invoice_id:
            raise PaymentError("Payment voucher invoice_id does not match invoice.")
        if proof.chain_id != invoice.chain_id or proof.asset.upper() != invoice.asset.upper():
            raise PaymentError("Payment voucher chain or asset does not match invoice.")
        if proof.recipient_address.lower() != invoice.recipient_address.lower():
            raise PaymentError("Payment voucher recipient does not match provider EVM address.")
        if proof.amount_atomic < invoice.amount_atomic:
            raise PaymentError(
                f"Payment voucher underpaid: got {proof.amount_atomic}, required {invoice.amount_atomic}."
            )
        if not self.allow_any_valid_key and proof.payer_public_key not in self.trusted_payer_pubkeys:
            raise PaymentError("Payer channel public key is not trusted by this provider.")
        try:
            ok = verify_payload(
                proof.signable_payload(),
                proof.signature,
                proof.payer_public_key,
                sig_alg=proof.sig_alg,
            )
        except UnsupportedAlgorithmError as exc:
            raise PaymentError(str(exc)) from exc
        if not ok:
            raise PaymentError(f"Payment voucher '{proof.sig_alg}' signature verification failed.")


class EvmJsonRpcVerifier:
    """Pure-stdlib EVM JSON-RPC verifier for native ETH and ERC-20 (USDC) transfers."""

    def __init__(
        self,
        rpc_url: str,
        min_confirmations: int = 1,
        timeout: float = 10.0,
    ) -> None:
        self.rpc_url = validate_peer_url(rpc_url)
        self.min_confirmations = max(0, int(min_confirmations))
        self.timeout = timeout

    def _rpc_call(self, method: str, params: list[Any]) -> Any:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
        req = urllib.request.Request(
            self.rpc_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise PaymentError(f"EVM JSON-RPC call '{method}' failed: {exc}") from exc
        if "error" in data and data["error"] is not None:
            raise PaymentError(f"EVM JSON-RPC error in '{method}': {data['error']}")
        return data.get("result")

    def verify_payment(self, invoice: InferenceInvoice, proof: CryptoPaymentProof) -> None:
        if proof.method != "onchain_tx":
            raise PaymentError("EvmJsonRpcVerifier requires an 'onchain_tx' proof.")
        if proof.invoice_id != invoice.invoice_id:
            raise PaymentError("Payment proof invoice_id does not match invoice.")
        if proof.chain_id != invoice.chain_id or proof.asset.upper() != invoice.asset.upper():
            raise PaymentError("Payment proof chain_id or asset does not match invoice.")

        tx_hash = validate_tx_hash(proof.tx_hash)
        receipt = self._rpc_call("eth_getTransactionReceipt", [tx_hash])
        if not receipt:
            raise PaymentError(f"Transaction {tx_hash} is not yet mined or not found on RPC.")
        if str(receipt.get("status", "")).lower() != "0x1":
            raise PaymentError(f"Transaction {tx_hash} reverted on-chain (status != 0x1).")

        if self.min_confirmations > 0:
            tx_block = int(str(receipt["blockNumber"]), 16)
            latest_block = int(str(self._rpc_call("eth_blockNumber", [])), 16)
            confirmations = latest_block - tx_block + 1
            if confirmations < self.min_confirmations:
                raise PaymentError(
                    f"Transaction {tx_hash} has {confirmations} confirmations; {self.min_confirmations} required."
                )

        target_recipient = invoice.recipient_address.lower()

        if invoice.asset.upper() == "ETH":
            tx = self._rpc_call("eth_getTransactionByHash", [tx_hash])
            if not tx:
                raise PaymentError(f"Transaction body for {tx_hash} not found on RPC.")
            tx_to = str(tx.get("to") or "").lower()
            tx_val = int(str(tx.get("value", "0x0")), 16)
            if tx_to != target_recipient:
                raise PaymentError(f"ETH transfer recipient {tx_to} does not match provider {target_recipient}.")
            if tx_val < invoice.amount_atomic:
                raise PaymentError(f"ETH transfer underpaid: {tx_val} wei < {invoice.amount_atomic} wei.")
            return

        # ERC-20 (USDC) Transfer(address,address,uint256) log verification
        expected_contract = invoice.token_contract.lower()
        if not expected_contract:
            raise PaymentError(f"No ERC-20 token contract configured for {invoice.asset} on chain {invoice.chain_id}.")

        paid_total = 0
        for log in receipt.get("logs", []):
            if str(log.get("address", "")).lower() != expected_contract:
                continue
            topics = [str(t).lower() for t in log.get("topics", [])]
            if len(topics) < 3 or topics[0] != ERC20_TRANSFER_TOPIC:
                continue
            log_to = "0x" + topics[2][-40:]
            if log_to == target_recipient:
                paid_total += int(str(log.get("data", "0x0")), 16)

        if paid_total < invoice.amount_atomic:
            raise PaymentError(
                f"ERC-20 {invoice.asset} transfer to {target_recipient} underpaid: {paid_total} < {invoice.amount_atomic}."
            )
