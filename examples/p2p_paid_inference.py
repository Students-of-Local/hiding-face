#!/usr/bin/env python3
"""Example: Peer-to-peer crypto-paid model inference using Hiding Face.

Demonstrates a full end-to-end HTTP 402 payment handshake between two peers:
1. Provider packs a safe local model and starts an InferenceNode charging USDC on Base.
2. Client requests inference -> receives HTTP 402 with an Ed25519-signed invoice
   and EIP-681 wallet URI (compatible with Rainbow, MetaMask, Coinbase Wallet).
3. Client pays via payment callback (signed micropayment voucher here, or on-chain
   tx_hash via EvmJsonRpcVerifier in production) and receives the verified completion.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import hidingface


async def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        weight_file = tmp / "community-7b.gguf"
        weight_file.write_bytes(b"GGUF\x03\x00\x00\x00" + b"\x00" * 4096)

        store = hidingface.ModelStore(tmp / "provider_store")
        policy = hidingface.load_policy("trace-act-hr11301")
        manifest = store.pack_model(
            weight_file,
            hidingface.ModelMetadata(
                model_id="community/llama-7b",
                version="1.0.0",
                license="Apache-2.0",
                origin_country="US",
                parameters_billions=7.0,
            ),
            policy=policy,
            signing_key=hidingface.KeyPair.generate(),
        )

        payer_key = hidingface.KeyPair.generate()
        pricing = hidingface.PricingSchedule(
            recipient_address="0x243eeB1ae280044bcAA675185f1907477dfFd6a5",
            asset="USDC",
            chain_id=8453,  # Base
            price_per_1k_tokens_atomic=50_000,  # 0.05 USDC per 1k tokens
            min_request_atomic=10_000,          # 0.01 USDC minimum
        )
        verifier = hidingface.SignedVoucherVerifier(trusted_payer_pubkeys={payer_key.public_key_b64})

        node = hidingface.InferenceNode(
            store=store,
            policy=policy,
            backend=hidingface.EchoTestBackend(),
            pricing=pricing,
            payment_verifier=verifier,
            host="127.0.0.1",
            port=0,
        )
        url = await node.start()
        try:
            client = hidingface.InferenceClient()
            quote = await client.quote(url, manifest.metadata.model_id, max_tokens=256)
            assert quote is not None
            print("Signed Invoice ID:", quote.invoice_id)
            print("EIP-681 Wallet URI (Rainbow / MetaMask):", quote.eip681_uri)

            resp = await client.infer(
                provider_url=url,
                request=hidingface.InferenceRequest(
                    model_id=manifest.metadata.model_id,
                    prompt="Explain Merkle trees in one sentence.",
                    max_tokens=256,
                ),
                payment_callback=lambda inv: hidingface.create_signed_voucher_proof(inv, payer_key),
            )
            print("Payment verified:", resp.payment_verified)
            print("Completion:", resp.text)
        finally:
            await node.stop()


if __name__ == "__main__":
    asyncio.run(main())
