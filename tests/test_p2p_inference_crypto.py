"""End-to-end tests for P2P crypto-paid inference, HTTP 402, EIP-681, and EVM JSON-RPC verification."""

from __future__ import annotations

import asyncio
import json
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from hidingface.attestation import LocalEd25519IAP, ReceiptLedger, TrustedIssuerRegistry
from hidingface.crypto import KeyPair
from hidingface.inference import (
    EchoTestBackend,
    InferenceClient,
    InferenceNode,
    InferenceRequest,
    OpenAICompatibleBackend,
    PaymentRequiredError,
)
from hidingface.payments import (
    DEFAULT_USDC_CONTRACTS,
    ERC20_TRANSFER_TOPIC,
    EvmJsonRpcVerifier,
    PaymentError,
    PricingSchedule,
    SignedVoucherVerifier,
    create_onchain_tx_proof,
    create_signed_voucher_proof,
    issue_invoice,
)
from hidingface.policy import load_policy
from hidingface.security import SecurityError
from hidingface.store import ModelStore
from hidingface.swarm import ComplianceDeniedError
from hidingface.types import AssuranceLevel, ModelMetadata, TransferAction

PROVIDER_ADDR = "0x243eeB1ae280044bcAA675185f1907477dfFd6a5"


def _seed_model(tmp_path: Path, model_id: str, params_b: float) -> tuple[ModelStore, str]:
    store = ModelStore(tmp_path / f"store_{model_id.replace('/', '_')}")
    weight = tmp_path / f"{model_id.replace('/', '_')}.gguf"
    weight.write_bytes(b"GGUF\x03\x00\x00\x00" + b"\x00" * 16 + b"\x11" * 2048)
    policy = load_policy("trace-act-hr11301")
    manifest = store.pack_model(
        weight,
        ModelMetadata(
            model_id=model_id,
            version="1.0.0",
            license="Apache-2.0",
            origin_country="US",
            parameters_billions=params_b,
        ),
        policy=policy,
        signing_key=KeyPair.generate(),
    )
    return store, manifest.merkle_root


def test_eip681_uris_for_rainbow_and_evm_wallets() -> None:
    kp = KeyPair.generate()
    # 1. USDC on Base (chain 8453)
    usdc_pricing = PricingSchedule(
        recipient_address=PROVIDER_ADDR,
        asset="USDC",
        chain_id=8453,
        price_per_1k_tokens_atomic=50_000,
    )
    usdc_inv = issue_invoice("community/llama-8b", "a" * 64, 1000, usdc_pricing, kp)
    assert usdc_inv.eip681_uri == (
        f"ethereum:{DEFAULT_USDC_CONTRACTS[8453]}@8453/transfer"
        f"?address={PROVIDER_ADDR}&uint256=50000"
    )
    assert usdc_inv.to_dict()["eip681_uri"] == usdc_inv.eip681_uri

    # 2. Native ETH on Ethereum Mainnet (chain 1)
    eth_pricing = PricingSchedule(
        recipient_address=PROVIDER_ADDR,
        asset="ETH",
        chain_id=1,
        price_per_1k_tokens_atomic=100_000_000_000_000,
    )
    eth_inv = issue_invoice("community/llama-8b", "a" * 64, 1000, eth_pricing, kp)
    assert eth_inv.eip681_uri == f"ethereum:{PROVIDER_ADDR}@1?value=100000000000000"


def test_p2p_paid_inference_402_settlement_and_replay_rejection(tmp_path: Path) -> None:
    async def _run() -> None:
        store, merkle_root = _seed_model(tmp_path, "community/llama-8b", params_b=8.0)
        policy = load_policy("trace-act-hr11301")
        payer_key = KeyPair.generate()
        pricing = PricingSchedule(
            recipient_address=PROVIDER_ADDR,
            asset="USDC",
            chain_id=8453,
            price_per_1k_tokens_atomic=40_000,
            min_request_atomic=10_000,
        )
        verifier = SignedVoucherVerifier(trusted_payer_pubkeys={payer_key.public_key_b64})
        node = InferenceNode(
            store=store,
            policy=policy,
            backend=EchoTestBackend(),
            pricing=pricing,
            payment_verifier=verifier,
            host="127.0.0.1",
            port=0,
        )
        url = await node.start()
        try:
            client = InferenceClient()
            req = InferenceRequest(model_id="community/llama-8b", prompt="hello decentralized peer", max_tokens=500)

            # 1. Missing payment returns HTTP 402 with signed invoice & EIP-681 URI
            with pytest.raises(PaymentRequiredError) as exc_info:
                await client.infer(url, req)
            inv = exc_info.value.invoice
            assert inv is not None
            assert inv.amount_atomic == 20_000
            assert inv.eip681_uri.startswith(f"ethereum:{DEFAULT_USDC_CONTRACTS[8453]}@8453/transfer")

            # 2. Valid signed voucher succeeds
            proof = create_signed_voucher_proof(inv, payer_key)
            resp = await client.infer(url, req, payment_proof=proof)
            assert resp.payment_verified is True
            assert resp.merkle_root == merkle_root
            assert "hello decentralized peer" in resp.text

            # 3. Replaying the exact same voucher proof is rejected with HTTP 402
            with pytest.raises(PaymentRequiredError, match="replay"):
                await client.infer(url, req, payment_proof=proof)

            # 4. Automatic payment_callback settles a fresh 402 transparently
            resp2 = await client.infer(
                url,
                req,
                payment_callback=lambda fresh_inv: create_signed_voucher_proof(fresh_inv, payer_key),
            )
            assert resp2.payment_verified is True
            assert node.stats["payments_verified"] == 2
            assert node.stats["payment_rejections"] == 1
        finally:
            await node.stop()

    asyncio.run(_run())


def test_p2p_covered_model_enforces_both_trace_403_and_crypto_402(tmp_path: Path) -> None:
    async def _run() -> None:
        store, _ = _seed_model(tmp_path, "frontier/big-120b", params_b=120.0)
        policy = load_policy("trace-act-hr11301")
        iap = LocalEd25519IAP("regulated-iap", "k1", KeyPair.generate())
        registry = TrustedIssuerRegistry([iap.trusted_key])
        payer_key = KeyPair.generate()
        pricing = PricingSchedule(
            recipient_address=PROVIDER_ADDR,
            asset="ETH",
            chain_id=8453,
            min_request_atomic=1_000_000_000_000,
        )
        ledger = ReceiptLedger(store.state_dir / "receipts.jsonl")
        node = InferenceNode(
            store=store,
            policy=policy,
            backend=EchoTestBackend(),
            pricing=pricing,
            payment_verifier=SignedVoucherVerifier(trusted_payer_pubkeys={payer_key.public_key_b64}),
            trusted_issuers=registry,
            ledger=ledger,
            host="127.0.0.1",
            port=0,
        )
        url = await node.start()
        try:
            client = InferenceClient()
            req = InferenceRequest(model_id="frontier/big-120b", prompt="analyze telemetry", max_tokens=128)

            # Missing TRACE attestation fails with 403 BEFORE payment
            with pytest.raises(ComplianceDeniedError, match="403"):
                await client.infer(url, req)

            # With valid zero-PII attestation + crypto payment callback, succeeds
            tok = iap.issue_token("opaque-user-9", scopes=(TransferAction.DOWNLOAD,), assurance_level=AssuranceLevel.KYC_L1)
            resp = await client.infer(
                url,
                req,
                attestation=tok,
                payment_callback=lambda inv: create_signed_voucher_proof(inv, payer_key),
            )
            assert resp.payment_verified is True
            assert resp.receipt_id is not None
            ok_chain, _ = ledger.verify_chain()
            assert ok_chain is True
        finally:
            await node.stop()

    asyncio.run(_run())


def test_evm_json_rpc_verifier_native_eth_and_erc20_usdc() -> None:
    usdc_contract = DEFAULT_USDC_CONTRACTS[8453]
    eth_tx = "0x" + "11" * 32
    usdc_tx = "0x" + "22" * 32
    reverted_tx = "0x" + "33" * 32
    underpaid_tx = "0x" + "44" * 32

    recipient_topic = "0x" + "00" * 12 + PROVIDER_ADDR[2:].lower()

    rpc_state: dict[str, Any] = {
        "latest_block": "0x100",
        "receipts": {
            eth_tx: {"status": "0x1", "blockNumber": "0xfd", "logs": []},
            usdc_tx: {
                "status": "0x1",
                "blockNumber": "0xfe",
                "logs": [
                    {
                        "address": usdc_contract,
                        "topics": [ERC20_TRANSFER_TOPIC, "0x" + "00" * 32, recipient_topic],
                        "data": hex(50_000),
                    }
                ],
            },
            reverted_tx: {"status": "0x0", "blockNumber": "0xfd", "logs": []},
            underpaid_tx: {"status": "0x1", "blockNumber": "0xfd", "logs": []},
        },
        "txs": {
            eth_tx: {"to": PROVIDER_ADDR, "value": hex(200_000_000_000_000)},
            underpaid_tx: {"to": PROVIDER_ADDR, "value": hex(10)},
        },
    }

    class RpcHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(ln).decode("utf-8"))
            method = req["method"]
            params = req.get("params", [])
            if method == "eth_blockNumber":
                res = rpc_state["latest_block"]
            elif method == "eth_getTransactionReceipt":
                res = rpc_state["receipts"].get(params[0])
            elif method == "eth_getTransactionByHash":
                res = rpc_state["txs"].get(params[0])
            else:
                res = None
            body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), RpcHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        verifier = EvmJsonRpcVerifier(rpc_url=f"http://127.0.0.1:{port}", min_confirmations=2)
        kp = KeyPair.generate()

        # 1. Valid native ETH transfer passes
        eth_inv = issue_invoice(
            "community/m", "a" * 64, 1000, PricingSchedule(PROVIDER_ADDR, "ETH", 8453, 100_000_000_000_000), kp
        )
        verifier.verify_payment(eth_inv, create_onchain_tx_proof(eth_inv, eth_tx))

        # 2. Valid ERC-20 USDC Transfer log passes
        usdc_inv = issue_invoice("community/m", "a" * 64, 1000, PricingSchedule(PROVIDER_ADDR, "USDC", 8453, 50_000), kp)
        verifier.verify_payment(usdc_inv, create_onchain_tx_proof(usdc_inv, usdc_tx))

        # 3. Reverted tx fails
        with pytest.raises(PaymentError, match="reverted"):
            verifier.verify_payment(eth_inv, create_onchain_tx_proof(eth_inv, reverted_tx))

        # 4. Underpaid ETH tx fails
        with pytest.raises(PaymentError, match="underpaid"):
            verifier.verify_payment(eth_inv, create_onchain_tx_proof(eth_inv, underpaid_tx))

        # 5. Insufficient confirmations fails
        strict_verifier = EvmJsonRpcVerifier(rpc_url=f"http://127.0.0.1:{port}", min_confirmations=10)
        with pytest.raises(PaymentError, match="confirmations"):
            strict_verifier.verify_payment(eth_inv, create_onchain_tx_proof(eth_inv, eth_tx))
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def test_openai_compatible_backend_adapter(tmp_path: Path) -> None:
    class FakeLlamaServer(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(ln).decode("utf-8"))
            user_msg = payload["messages"][-1]["content"]
            body = json.dumps(
                {
                    "choices": [{"message": {"content": f"llama-reply:{user_msg}"}}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 7},
                }
            ).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), FakeLlamaServer)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        store, _ = _seed_model(tmp_path, "community/llama-8b", params_b=8.0)
        manifest = store.get_manifest("community/llama-8b")
        backend = OpenAICompatibleBackend(base_url=f"http://127.0.0.1:{port}")
        text, ptoks, ctoks = asyncio.run(
            backend.generate(manifest, InferenceRequest(model_id="community/llama-8b", prompt="ping"))
        )
        assert text == "llama-reply:ping"
        assert (ptoks, ctoks) == (5, 7)
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def test_concurrent_double_spend_race_blocked_and_rpc_ssrf_rejected(tmp_path: Path) -> None:
    with pytest.raises(SecurityError):
        EvmJsonRpcVerifier(rpc_url="file:///etc/passwd")

    async def _run() -> None:
        store, _ = _seed_model(tmp_path, "local/race-7b", params_b=7.0)
        policy = load_policy("trace-act-hr11301")
        payer_key = KeyPair.generate()
        pricing = PricingSchedule(recipient_address=PROVIDER_ADDR, asset="USDC", chain_id=8453, min_request_atomic=10_000)

        class SlowVerifier(SignedVoucherVerifier):
            def verify_payment(self, invoice: Any, proof: Any) -> None:
                super().verify_payment(invoice, proof)
                import time

                time.sleep(0.05)

        node = InferenceNode(
            store=store,
            policy=policy,
            backend=EchoTestBackend(),
            pricing=pricing,
            payment_verifier=SlowVerifier(trusted_payer_pubkeys={payer_key.public_key_b64}),
            host="127.0.0.1",
            port=0,
        )
        url = await node.start()
        try:
            client = InferenceClient()
            inv = await client.quote(url, "local/race-7b", max_tokens=64)
            assert inv is not None
            proof = create_signed_voucher_proof(inv, payer_key)
            req = InferenceRequest(model_id="local/race-7b", prompt="race test", max_tokens=64)

            results = await asyncio.gather(
                *(client.infer(url, req, payment_proof=proof) for _ in range(5)),
                return_exceptions=True,
            )
            successes = [r for r in results if not isinstance(r, BaseException)]
            denials = [r for r in results if isinstance(r, PaymentRequiredError)]
            assert len(successes) == 1
            assert len(denials) == 4
            assert node.stats["payments_verified"] == 1
        finally:
            await node.stop()

    asyncio.run(_run())
