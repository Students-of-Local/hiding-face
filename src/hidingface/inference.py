"""Peer-to-Peer Crypto-Paid Inference Mesh for Hiding Face.

Allows any node to serve inference for locally verified models to other peers,
enforcing:
1. Adaptive TRACE Act compliance (HTTP 403 for covered models without valid
   zero-PII Ed25519 Compliance Attestation Token).
2. Direct peer-to-peer EVM crypto settlement (HTTP 402 Payment Required with
   Ed25519-signed invoice -> ETH/USDC on-chain RPC or off-chain channel voucher
   -> replay-protected execution).
3. Pluggable InferenceBackend seam (`OpenAICompatibleBackend` for llama-server,
   Ollama, vLLM, Local Studio; or any custom Python backend).
"""

from __future__ import annotations

import asyncio
import json
import time
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Protocol
from urllib.parse import urlparse

from hidingface._io import decode_chunked_body
from hidingface.attestation import (
    AttestationError,
    ReceiptLedger,
    RevocationList,
    TrustedIssuerRegistry,
    decode_token_header,
    encode_token_header,
    verify_attestation_token,
)
from hidingface.compute import OperatorSchedulePolicy
from hidingface.crypto import (
    KeyPair,
    post_quantum_native_available,
    supported_hash_algorithms,
    supported_signature_algorithms,
)
from hidingface.e2ee import (
    EncryptedEnvelope,
    EncryptionError,
    HybridKemKeyPair,
    open_json,
    pq_kem_native_available,
    seal_json,
    supported_kem_algorithms,
)
from hidingface.payments import (
    DEFAULT_USDC_CONTRACTS,
    SUPPORTED_ASSETS,
    CryptoPaymentProof,
    InferenceInvoice,
    PaymentError,
    PaymentVerifier,
    PricingSchedule,
    SpentPaymentStore,
    decode_payment_header,
    encode_payment_header,
    issue_invoice,
    verify_invoice_signature,
)
from hidingface.policy import PolicyRulepack, evaluate_manifest
from hidingface.security import validate_peer_url
from hidingface.sentinel import AntiSpySentinel
from hidingface.store import ModelStore
from hidingface.swarm import (
    MAX_HTTP_BODY_BYTES,
    MAX_HTTP_HEADER_BYTES,
    ComplianceDeniedError,
    SwarmError,
    _open_connection_with_optional_socks5,
)
from hidingface.types import (
    PROTOCOL_VERSION,
    SUPPORTED_SCHEMA_MAJOR,
    ComplianceAttestationToken,
    ModelManifest,
    TransferAction,
)

MAX_INFERENCE_REQUEST_BYTES = 2 * 1024 * 1024
MAX_ACTIVE_INVOICES = 4096


class PaymentRequiredError(SwarmError):
    """Raised on HTTP 402 carrying the provider's signed InferenceInvoice."""

    def __init__(self, message: str, invoice: InferenceInvoice | None = None) -> None:
        super().__init__(message)
        self.invoice = invoice


@dataclass(frozen=True)
class InferenceRequest:
    model_id: str
    prompt: str
    max_tokens: int = 256
    temperature: float = 0.2
    system_prompt: str = ""
    messages: tuple[dict[str, str], ...] = ()
    attachments: tuple[dict[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "model_id": self.model_id,
            "prompt": self.prompt,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "system_prompt": self.system_prompt,
        }
        if self.messages:
            out["messages"] = [dict(m) for m in self.messages]
        if self.attachments:
            out["attachments"] = [dict(a) for a in self.attachments]
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InferenceRequest:
        prompt = str(data.get("prompt", ""))
        if not prompt.strip():
            raise ValueError("Inference request requires a non-empty 'prompt'.")
        max_tokens = int(data.get("max_tokens", 256))
        if max_tokens < 1 or max_tokens > 32768:
            raise ValueError("max_tokens must be between 1 and 32768.")
        return cls(
            model_id=str(data["model_id"]).strip(),
            prompt=prompt,
            max_tokens=max_tokens,
            temperature=float(data.get("temperature", 0.2)),
            system_prompt=str(data.get("system_prompt", "")),
            messages=tuple(dict(m) for m in data.get("messages", ())),
            attachments=tuple(dict(a) for a in data.get("attachments", ())),
        )


@dataclass(frozen=True)
class InferenceResponse:
    model_id: str
    merkle_root: str
    text: str
    prompt_tokens: int
    completion_tokens: int
    payment_verified: bool
    invoice_id: str | None = None
    receipt_id: str | None = None
    reasoning_trace: str = ""
    encrypted: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "model_id": self.model_id,
            "merkle_root": self.merkle_root,
            "text": self.text,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "payment_verified": self.payment_verified,
            "invoice_id": self.invoice_id,
            "receipt_id": self.receipt_id,
        }
        if self.reasoning_trace:
            out["reasoning_trace"] = self.reasoning_trace
        if self.encrypted:
            out["encrypted"] = True
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InferenceResponse:
        return cls(
            model_id=str(data["model_id"]),
            merkle_root=str(data["merkle_root"]),
            text=str(data["text"]),
            prompt_tokens=int(data["prompt_tokens"]),
            completion_tokens=int(data["completion_tokens"]),
            payment_verified=bool(data.get("payment_verified", False)),
            invoice_id=data.get("invoice_id"),
            receipt_id=data.get("receipt_id"),
            reasoning_trace=str(data.get("reasoning_trace", "")),
            encrypted=bool(data.get("encrypted", False)),
        )


class InferenceBackend(Protocol):
    """Extensible framework seam for running local model inference."""

    async def generate(self, manifest: ModelManifest, request: InferenceRequest) -> tuple[str, int, int]:
        """Return (output_text, prompt_tokens, completion_tokens)."""
        ...


class EchoTestBackend:
    """Deterministic zero-GPU backend for framework development and CI tests."""

    async def generate(self, manifest: ModelManifest, request: InferenceRequest) -> tuple[str, int, int]:
        prompt_tokens = max(1, len(request.prompt.split()))
        reply = f"[{manifest.metadata.model_id}@{manifest.merkle_root[:8]}] {request.prompt}"
        completion_tokens = min(request.max_tokens, max(1, len(reply.split())))
        return reply, prompt_tokens, completion_tokens


class OpenAICompatibleBackend:
    """Adapter for llama-server (llama.cpp), Ollama, vLLM, or Local Studio."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        api_key: str = "",
        upstream_model_override: str | None = None,
        timeout: float = 120.0,
    ) -> None:
        self.base_url = validate_peer_url(base_url)
        self.api_key = api_key
        self.upstream_model_override = upstream_model_override
        self.timeout = timeout

    def _call_sync(self, model_name: str, request: InferenceRequest) -> tuple[str, int, int]:
        messages = []
        if request.system_prompt:
            messages.append({"role": "system", "content": request.system_prompt})
        messages.append({"role": "user", "content": request.prompt})

        payload = {
            "model": self.upstream_model_override or model_name,
            "messages": messages,
            "max_tokens": request.max_tokens,
            "temperature": request.temperature,
            "stream": False,
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        req = urllib.request.Request(
            f"{self.base_url}/v1/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        text = str(data["choices"][0]["message"]["content"])
        usage = data.get("usage", {})
        prompt_tokens = int(usage.get("prompt_tokens", max(1, len(request.prompt.split()))))
        completion_tokens = int(usage.get("completion_tokens", max(1, len(text.split()))))
        return text, prompt_tokens, completion_tokens

    async def generate(self, manifest: ModelManifest, request: InferenceRequest) -> tuple[str, int, int]:
        return await asyncio.to_thread(self._call_sync, manifest.metadata.model_id, request)


async def _http_request(
    peer_url: str,
    method: str,
    path: str,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    proxy_url: str | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], bytes]:
    clean_base = validate_peer_url(peer_url)
    parsed = urlparse(clean_base)
    use_tls = parsed.scheme == "https"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if use_tls else 80)
    full_path = f"{parsed.path}{path}"

    reader, writer = await _open_connection_with_optional_socks5(
        host, port, use_tls=use_tls, proxy_url=proxy_url, timeout=timeout
    )
    try:
        req_headers = {
            "Host": parsed.netloc,
            "Connection": "close",
            "User-Agent": "HidingFace/1",
        }
        if body:
            req_headers["Content-Type"] = "application/json"
            req_headers["Content-Length"] = str(len(body))
        if headers:
            req_headers.update(headers)

        head = "\r\n".join([f"{method} {full_path} HTTP/1.1"] + [f"{k}: {v}" for k, v in req_headers.items()] + ["", ""])
        writer.write(head.encode("ascii") + body)
        await writer.drain()

        raw_headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        if len(raw_headers) > MAX_HTTP_HEADER_BYTES:
            raise SwarmError("Provider response headers exceeded safety limit.")
        lines = raw_headers[:-4].decode("iso-8859-1").split("\r\n")
        status_code = int(lines[0].split(" ", 2)[1])
        resp_headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()

        cl = resp_headers.get("content-length")
        if cl is not None:
            ln = int(cl)
            if ln > MAX_HTTP_BODY_BYTES:
                raise SwarmError("Provider response body exceeded cap.")
            resp_body = await asyncio.wait_for(reader.readexactly(ln), timeout=timeout)
        else:
            raw_body = await asyncio.wait_for(reader.read(MAX_HTTP_BODY_BYTES + 1), timeout=timeout)
            if len(raw_body) > MAX_HTTP_BODY_BYTES:
                raise SwarmError("Provider response body exceeded cap.")
            if "chunked" in resp_headers.get("transfer-encoding", "").lower():
                resp_body = decode_chunked_body(raw_body, MAX_HTTP_BODY_BYTES)
            else:
                resp_body = raw_body
        return status_code, resp_headers, resp_body
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


class InferenceNode:
    """P2P inference provider enforcing TRACE compliance (403) and crypto settlement (402)."""

    def __init__(
        self,
        store: ModelStore,
        policy: PolicyRulepack,
        backend: InferenceBackend,
        pricing: PricingSchedule | None = None,
        payment_verifier: PaymentVerifier | None = None,
        trusted_issuers: TrustedIssuerRegistry | None = None,
        ledger: ReceiptLedger | None = None,
        spent_store: SpentPaymentStore | None = None,
        revocations: RevocationList | None = None,
        sentinel: AntiSpySentinel | None = None,
        provider_key: KeyPair | None = None,
        kem_keypair: HybridKemKeyPair | None = None,
        require_encrypted_requests: bool = False,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.store = store
        self.policy = policy
        self.backend = backend
        self.pricing = pricing
        self.payment_verifier = payment_verifier
        self.trusted_issuers = trusted_issuers or TrustedIssuerRegistry()
        self.ledger = ledger or ReceiptLedger(store.state_dir / "receipts.jsonl")
        self.spent_store = spent_store or SpentPaymentStore(store.state_dir / "spent_payments.jsonl")
        self.revocations = (
            revocations
            if revocations is not None
            else RevocationList.load(store.state_dir / "revocations.json")
        )
        self.sentinel = sentinel or AntiSpySentinel()
        self.provider_key = provider_key or KeyPair.generate()
        self.kem_keypair = kem_keypair or HybridKemKeyPair.generate()
        self.require_encrypted_requests = require_encrypted_requests
        self.host = host
        self.port = port
        self._server: asyncio.AbstractServer | None = None
        self._invoices: dict[str, InferenceInvoice] = {}
        self._inflight_payments: set[str] = set()
        self.stats = {
            "completions_served": 0,
            "quotes_issued": 0,
            "payments_verified": 0,
            "payment_rejections": 0,
            "compliance_denials": 0,
        }

        if self.pricing is not None and not self.pricing.is_free and self.payment_verifier is None:
            raise ValueError("Non-free pricing requires a PaymentVerifier (EvmJsonRpcVerifier or SignedVoucherVerifier).")

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    async def start(self) -> str:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        if self._server.sockets:
            self.port = self._server.sockets[0].getsockname()[1]
        return self.url

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _send_json(self, writer: asyncio.StreamWriter, status: int, reason: str, obj: Any) -> None:
        body = json.dumps(obj, sort_keys=True).encode("utf-8")
        headers = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "X-HidingFace-Protocol: 1\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        writer.write(headers + body)
        await writer.drain()

    def _mint_and_store_invoice(self, manifest: ModelManifest, max_tokens: int) -> InferenceInvoice:
        assert self.pricing is not None
        now = int(time.time())
        expired = [k for k, v in self._invoices.items() if v.expires_at <= now]
        for k in expired:
            self._invoices.pop(k, None)
        while len(self._invoices) >= MAX_ACTIVE_INVOICES:
            oldest_key = next(iter(self._invoices))
            self._invoices.pop(oldest_key, None)

        inv = issue_invoice(
            model_id=manifest.metadata.model_id,
            merkle_root=manifest.merkle_root,
            max_tokens=max_tokens,
            pricing=self.pricing,
            provider_key=self.provider_key,
            now=now,
        )
        self._invoices[inv.invoice_id] = inv
        self.stats["quotes_issued"] += 1
        return inv

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            if len(raw_head) > MAX_HTTP_HEADER_BYTES:
                await self._send_json(writer, 431, "Headers Too Large", {"error": "HEADERS_TOO_LARGE"})
                return
            lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) < 2:
                await self._send_json(writer, 400, "Bad Request", {"error": "MALFORMED_REQUEST"})
                return
            method, path = parts[0].upper(), parts[1].split("?", 1)[0]
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            body = b""
            cl = headers.get("content-length")
            if cl:
                length = int(cl)
                if length < 0 or length > MAX_INFERENCE_REQUEST_BYTES:
                    await self._send_json(writer, 413, "Payload Too Large", {"error": "PAYLOAD_TOO_LARGE"})
                    return
                if length > 0:
                    body = await asyncio.wait_for(reader.readexactly(length), timeout=15.0)

            peername = writer.get_extra_info("peername")
            client_source = str(peername[0]) if isinstance(peername, tuple) and peername else "unknown"
            verdict = self.sentinel.inspect_request(
                client_source=client_source,
                path=path,
                pow_solution=headers.get("x-hidingface-pow-solution", "").strip(),
            )
            if not verdict.allowed:
                payload: dict[str, Any] = {"error": verdict.error_code, "detail": verdict.reason}
                if verdict.pow_challenge:
                    payload["pow_challenge"] = verdict.pow_challenge
                    payload["pow_difficulty_bits"] = verdict.pow_difficulty_bits
                reason_phrase = "Too Many Requests" if verdict.status_code == 429 else "Forbidden"
                await self._send_json(writer, verdict.status_code, reason_phrase, payload)
                return

            if method == "GET" and path == "/v1/inference/health":
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {
                        "status": "ok",
                        "policy_id": self.policy.policy_id,
                        "provider_public_key": self.provider_key.public_key_b64,
                        "kem_public_key_b64": self.kem_keypair.public_key_b64,
                        "kem_alg": self.kem_keypair.kem_alg,
                        "e2ee_supported": True,
                        "require_encrypted_requests": self.require_encrypted_requests,
                        "pricing": self.pricing.to_dict() if self.pricing else {"free": True},
                    },
                )
                return

            if method == "GET" and path == "/v1/inference/capabilities":
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {
                        "protocol_versions": [PROTOCOL_VERSION],
                        "schema_major": SUPPORTED_SCHEMA_MAJOR,
                        "hash_algorithms": list(supported_hash_algorithms()),
                        "signature_algorithms": list(supported_signature_algorithms()),
                        "kem_algorithms": list(supported_kem_algorithms()),
                        "post_quantum_native": post_quantum_native_available(),
                        "post_quantum_kem_native": pq_kem_native_available(),
                        "e2ee_supported": True,
                        "require_encrypted_requests": self.require_encrypted_requests,
                        "payment_methods": ["onchain_tx", "signed_voucher"],
                        "supported_assets": sorted(SUPPORTED_ASSETS),
                        "supported_chains": sorted(DEFAULT_USDC_CONTRACTS.keys()),
                        "policy_id": self.policy.policy_id,
                        "zero_pii_logging": True,
                        "revocation_enforced": True,
                    },
                )
                return

            if method == "GET" and path == "/v1/inference/models":
                models = []
                for m in self.store.list_manifests():
                    d = evaluate_manifest(m, self.policy, TransferAction.DOWNLOAD)
                    models.append(
                        {
                            "model_id": m.metadata.model_id,
                            "version": m.metadata.version,
                            "merkle_root": m.merkle_root,
                            "tier": d.tier.value,
                            "attestation_required": d.attestation_required,
                            "pricing": self.pricing.to_dict() if self.pricing else {"free": True},
                        }
                    )
                await self._send_json(writer, 200, "OK", {"models": models, "policy_id": self.policy.policy_id})
                return

            if method == "POST" and path == "/v1/inference/quote":
                data = json.loads(body.decode("utf-8"))
                ref = str(data["model_id"])
                max_tokens = int(data.get("max_tokens", 256))
                try:
                    manifest = self.store.get_manifest(ref)
                except FileNotFoundError:
                    await self._send_json(writer, 404, "Not Found", {"error": "MODEL_NOT_FOUND"})
                    return
                if self.pricing is None or self.pricing.is_free:
                    await self._send_json(writer, 200, "OK", {"free": True, "model_id": manifest.metadata.model_id})
                    return
                inv = self._mint_and_store_invoice(manifest, max_tokens)
                await self._send_json(writer, 200, "OK", {"free": False, "invoice": inv.to_dict()})
                return

            if method == "POST" and path == "/v1/inference/completions":
                sched = OperatorSchedulePolicy.load(self.store.state_dir / "schedule.json")
                sched_ok, sched_reason = sched.is_role_active("inference")
                if not sched_ok:
                    await self._send_json(
                        writer,
                        503,
                        "Service Unavailable",
                        {"error": "NODE_PAUSED", "detail": sched_reason},
                    )
                    return
                is_encrypted = headers.get("x-hidingface-encrypted", "").strip() == "1"
                reply_kem_pub = ""
                reply_kem_alg = ""
                if not is_encrypted and self.require_encrypted_requests:
                    await self._send_json(
                        writer,
                        426,
                        "Upgrade Required",
                        {
                            "error": "ENCRYPTION_REQUIRED",
                            "detail": "Provider requires Hybrid PQ E2EE requests (X-HidingFace-Encrypted: 1).",
                            "kem_public_key_b64": self.kem_keypair.public_key_b64,
                            "kem_alg": self.kem_keypair.kem_alg,
                        },
                    )
                    return

                try:
                    raw_json = json.loads(body.decode("utf-8"))
                    if is_encrypted:
                        env = EncryptedEnvelope.from_dict(raw_json["envelope"])
                        reply_kem_pub = str(raw_json["reply_kem_public_key_b64"])
                        reply_kem_alg = str(raw_json.get("reply_kem_alg", self.kem_keypair.kem_alg))
                        decrypted_req = open_json(
                            env, self.kem_keypair, expected_aad=b"hidingface:infer:req:v1"
                        )
                        req_obj = InferenceRequest.from_dict(decrypted_req)
                    else:
                        req_obj = InferenceRequest.from_dict(raw_json)
                except (EncryptionError, Exception) as exc:
                    await self._send_json(writer, 400, "Bad Request", {"error": f"INVALID_REQUEST: {exc}"})
                    return

                try:
                    manifest = self.store.get_manifest(req_obj.model_id)
                except FileNotFoundError:
                    await self._send_json(writer, 404, "Not Found", {"error": "MODEL_NOT_FOUND"})
                    return

                # 1. Fail-closed TRACE Act compliance check
                decision = evaluate_manifest(manifest, self.policy, TransferAction.DOWNLOAD)
                if not decision.allowed:
                    self.stats["compliance_denials"] += 1
                    await self._send_json(
                        writer,
                        403,
                        "Forbidden",
                        {"error": "POLICY_BLOCKED", "reasons": list(decision.reasons)},
                    )
                    return

                token: ComplianceAttestationToken | None = None
                if decision.attestation_required:
                    raw_att = headers.get("x-hidingface-attestation", "").strip()
                    if not raw_att:
                        self.stats["compliance_denials"] += 1
                        await self._send_json(
                            writer,
                            403,
                            "Forbidden",
                            {
                                "error": "COMPLIANCE_ATTESTATION_REQUIRED",
                                "policy_id": self.policy.policy_id,
                                "minimum_assurance": decision.minimum_assurance.value,
                            },
                        )
                        return
                    try:
                        token = decode_token_header(raw_att)
                        verify_attestation_token(
                            token=token,
                            registry=self.trusted_issuers,
                            required_action=TransferAction.DOWNLOAD,
                            minimum_assurance=decision.minimum_assurance,
                            max_ttl_seconds=self.policy.max_attestation_ttl_seconds,
                            revocations=self.revocations,
                        )
                    except AttestationError as exc:
                        self.stats["compliance_denials"] += 1
                        self.sentinel.record_auth_failure(client_source)
                        await self._send_json(writer, 403, "Forbidden", {"error": "ATTESTATION_INVALID", "detail": str(exc)})
                        return

                # 2. HTTP 402 direct P2P crypto settlement check (with concurrent double-spend lock)
                payment_verified = False
                invoice_id: str | None = None
                if self.pricing is not None and not self.pricing.is_free:
                    raw_proof = headers.get("x-hidingface-payment-proof", "").strip()
                    if not raw_proof:
                        inv = self._mint_and_store_invoice(manifest, req_obj.max_tokens)
                        await self._send_json(
                            writer,
                            402,
                            "Payment Required",
                            {"error": "PAYMENT_REQUIRED", "invoice": inv.to_dict()},
                        )
                        return

                    reserved_key: str | None = None
                    try:
                        proof = decode_payment_header(raw_proof)
                        replay_key = proof.replay_key
                        if replay_key in self._inflight_payments or self.spent_store.is_spent(replay_key):
                            raise PaymentError("Payment proof has already been redeemed (replay rejected).")
                        invoice = self._invoices.get(proof.invoice_id)
                        if invoice is None:
                            raise PaymentError(f"Unknown or expired invoice_id '{proof.invoice_id}'.")
                        if invoice.model_id != manifest.metadata.model_id or req_obj.max_tokens > invoice.max_tokens:
                            raise PaymentError("Request exceeds the quoted model or max_tokens for this invoice.")
                        verify_invoice_signature(invoice, self.provider_key.public_key_b64)
                        self._inflight_payments.add(replay_key)
                        reserved_key = replay_key
                        assert self.payment_verifier is not None
                        await asyncio.to_thread(self.payment_verifier.verify_payment, invoice, proof)
                        self.spent_store.mark_spent(replay_key, invoice.invoice_id)
                        self._invoices.pop(invoice.invoice_id, None)
                        payment_verified = True
                        invoice_id = invoice.invoice_id
                        self.stats["payments_verified"] += 1
                    except PaymentError as exc:
                        self.stats["payment_rejections"] += 1
                        self.sentinel.record_auth_failure(client_source)
                        await self._send_json(
                            writer,
                            402,
                            "Payment Required",
                            {"error": "PAYMENT_INVALID", "detail": str(exc)},
                        )
                        return
                    finally:
                        if reserved_key is not None:
                            self._inflight_payments.discard(reserved_key)

                # 3. Run inference via pluggable backend
                text, prompt_toks, comp_toks = await self.backend.generate(manifest, req_obj)
                self.stats["completions_served"] += 1

                rcpt_id: str | None = None
                if token is not None or payment_verified:
                    rcpt = self.ledger.append(
                        action=TransferAction.DOWNLOAD,
                        model_id=manifest.metadata.model_id,
                        merkle_root=manifest.merkle_root,
                        policy_id=self.policy.policy_id,
                        tier=decision.tier,
                        outcome="inference_paid" if payment_verified else "inference_attested",
                        token=token,
                    )
                    rcpt_id = rcpt.receipt_id

                resp = InferenceResponse(
                    model_id=manifest.metadata.model_id,
                    merkle_root=manifest.merkle_root,
                    text=text,
                    prompt_tokens=prompt_toks,
                    completion_tokens=comp_toks,
                    payment_verified=payment_verified,
                    invoice_id=invoice_id,
                    receipt_id=rcpt_id,
                    encrypted=is_encrypted,
                )
                if is_encrypted:
                    resp_env = seal_json(
                        resp.to_dict(),
                        recipient_public_key_b64=reply_kem_pub,
                        recipient_kem_alg=reply_kem_alg,
                        aad=b"hidingface:infer:resp:v1",
                    )
                    await self._send_json(writer, 200, "OK", {"encrypted": True, "envelope": resp_env.to_dict()})
                else:
                    await self._send_json(writer, 200, "OK", resp.to_dict())
                return

            await self._send_json(writer, 404, "Not Found", {"error": "ROUTE_NOT_FOUND"})
        except asyncio.TimeoutError:
            pass
        except Exception:
            try:
                await self._send_json(writer, 500, "Internal Error", {"error": "INTERNAL_ERROR"})
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class InferenceClient:
    """Peer inference client supporting HTTP 402 auto-settlement and SOCKS5h/Tor routing."""

    def __init__(self, proxy_url: str | None = None, timeout: float = 60.0) -> None:
        self.proxy_url = proxy_url
        self.timeout = timeout

    async def health(self, provider_url: str) -> dict[str, Any]:
        status, _, body = await _http_request(
            provider_url, "GET", "/v1/inference/health", proxy_url=self.proxy_url, timeout=self.timeout
        )
        if status != 200:
            raise SwarmError(f"Provider {provider_url} returned HTTP {status} for /v1/inference/health.")
        return json.loads(body.decode("utf-8"))

    async def capabilities(self, provider_url: str) -> dict[str, Any]:
        status, _, body = await _http_request(
            provider_url, "GET", "/v1/inference/capabilities", proxy_url=self.proxy_url, timeout=self.timeout
        )
        if status != 200:
            raise SwarmError(f"Provider {provider_url} returned HTTP {status} for /v1/inference/capabilities.")
        return json.loads(body.decode("utf-8"))

    async def list_models(self, provider_url: str) -> dict[str, Any]:
        status, _, body = await _http_request(
            provider_url, "GET", "/v1/inference/models", proxy_url=self.proxy_url, timeout=self.timeout
        )
        if status != 200:
            raise SwarmError(f"Provider {provider_url} returned HTTP {status} for /v1/inference/models.")
        return json.loads(body.decode("utf-8"))

    async def quote(self, provider_url: str, model_id: str, max_tokens: int = 256) -> InferenceInvoice | None:
        payload = json.dumps({"model_id": model_id, "max_tokens": max_tokens}).encode("utf-8")
        status, _, body = await _http_request(
            provider_url, "POST", "/v1/inference/quote", body=payload, proxy_url=self.proxy_url, timeout=self.timeout
        )
        if status != 200:
            raise SwarmError(f"Quote failed on {provider_url} (HTTP {status}): {body.decode('utf-8', errors='replace')}")
        data = json.loads(body.decode("utf-8"))
        if data.get("free"):
            return None
        return InferenceInvoice.from_dict(data["invoice"])

    async def infer(
        self,
        provider_url: str,
        request: InferenceRequest,
        attestation: ComplianceAttestationToken | None = None,
        payment_proof: CryptoPaymentProof | None = None,
        payment_callback: Callable[[InferenceInvoice], CryptoPaymentProof] | None = None,
        encrypted: bool = False,
    ) -> InferenceResponse:
        headers: dict[str, str] = {}
        if attestation is not None:
            headers["X-HidingFace-Attestation"] = encode_token_header(attestation)
        if payment_proof is not None:
            headers["X-HidingFace-Payment-Proof"] = encode_payment_header(payment_proof)

        reply_kp: HybridKemKeyPair | None = None
        if encrypted:
            info = await self.health(provider_url)
            prov_kem_pub = str(info["kem_public_key_b64"])
            prov_kem_alg = str(info["kem_alg"])
            reply_kp = HybridKemKeyPair.generate(kem_alg=prov_kem_alg)
            env = seal_json(
                request.to_dict(),
                recipient_public_key_b64=prov_kem_pub,
                recipient_kem_alg=prov_kem_alg,
                aad=b"hidingface:infer:req:v1",
            )
            headers["X-HidingFace-Encrypted"] = "1"
            payload = json.dumps(
                {
                    "envelope": env.to_dict(),
                    "reply_kem_public_key_b64": reply_kp.public_key_b64,
                    "reply_kem_alg": reply_kp.kem_alg,
                }
            ).encode("utf-8")
        else:
            payload = json.dumps(request.to_dict()).encode("utf-8")

        status, _, body = await _http_request(
            provider_url,
            "POST",
            "/v1/inference/completions",
            body=payload,
            headers=headers,
            proxy_url=self.proxy_url,
            timeout=self.timeout,
        )

        if status == 403:
            raise ComplianceDeniedError(f"Provider {provider_url} denied inference (403): {body.decode('utf-8', errors='replace')}")

        if status == 402:
            data = json.loads(body.decode("utf-8"))
            inv = InferenceInvoice.from_dict(data["invoice"]) if "invoice" in data else None
            if inv is not None and payment_callback is not None and payment_proof is None:
                proof = payment_callback(inv)
                return await self.infer(
                    provider_url=provider_url,
                    request=request,
                    attestation=attestation,
                    payment_proof=proof,
                    payment_callback=None,
                    encrypted=encrypted,
                )
            raise PaymentRequiredError(
                f"Provider {provider_url} requires crypto payment (402): {data.get('detail') or data.get('error')}",
                invoice=inv,
            )

        if status != 200:
            raise SwarmError(f"Provider {provider_url} returned HTTP {status}: {body.decode('utf-8', errors='replace')}")

        resp_data = json.loads(body.decode("utf-8"))
        if encrypted and reply_kp is not None and resp_data.get("encrypted"):
            dec = open_json(
                EncryptedEnvelope.from_dict(resp_data["envelope"]),
                reply_kp,
                expected_aad=b"hidingface:infer:resp:v1",
            )
            dec["encrypted"] = True
            return InferenceResponse.from_dict(dec)
        return InferenceResponse.from_dict(resp_data)
