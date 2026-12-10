"""Command-line interface for Hiding Face (`hidingface` / `hf-hide`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import threading
from pathlib import Path

from hidingface.attestation import (
    LocalEd25519IAP,
    ReceiptLedger,
    TrustedIssuerKey,
    TrustedIssuerRegistry,
    verify_attestation_token,
)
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
    CryptoPaymentProof,
    EvmJsonRpcVerifier,
    InferenceInvoice,
    PricingSchedule,
    SignedVoucherVerifier,
    create_onchain_tx_proof,
)
from hidingface.policy import (
    DEFAULT_POLICY_NAME,
    evaluate_manifest,
    list_bundled_policies,
    load_policy,
)
from hidingface.store import DEFAULT_CHUNK_SIZE, ModelStore
from hidingface.swarm import SwarmClient, SwarmNode
from hidingface.types import (
    AssuranceLevel,
    ComplianceAttestationToken,
    ModelMetadata,
    TransferAction,
)
from hidingface.ui import LocalConsoleServer


def _load_or_create_keypair(path: Path) -> KeyPair:
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        return KeyPair(private_key_b64=data["private_key_b64"], public_key_b64=data["public_key_b64"])
    kp = KeyPair.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"private_key_b64": kp.private_key_b64, "public_key_b64": kp.public_key_b64}, indent=2) + "\n",
        encoding="utf-8",
    )
    path.chmod(0o600)
    return kp


def _cmd_publish(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policy(args.policy)
    signing_key = _load_or_create_keypair(store.state_dir / "publisher_key.json") if args.sign else None
    meta = ModelMetadata(
        model_id=args.id,
        version=args.version,
        license=args.license,
        origin_country=args.origin,
        parameters_billions=args.params,
        training_flops_exponent=args.flops,
        categories=tuple(c.strip().lower() for c in args.category if c.strip()),
        description=args.description,
    )
    manifest = store.pack_model(
        source_path=Path(args.source),
        metadata=meta,
        policy=policy,
        chunk_size=args.chunk_size,
        signing_key=signing_key,
    )
    decision = evaluate_manifest(manifest, policy, TransferAction.UPLOAD)
    out = {
        "model_id": manifest.metadata.model_id,
        "merkle_root": manifest.merkle_root,
        "total_bytes": manifest.total_bytes,
        "total_chunks": manifest.total_chunks,
        "signed": bool(manifest.signature),
        "compliance": decision.to_dict(),
    }
    print(json.dumps(out, indent=2))
    return 0


def _cmd_pull(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policy(args.policy)
    token: ComplianceAttestationToken | None = None
    if args.attestation:
        token = ComplianceAttestationToken.from_dict(
            json.loads(Path(args.attestation).read_text(encoding="utf-8"))
        )
    client = SwarmClient(
        store=store,
        policy=policy,
        proxy_url=args.proxy,
        concurrency=args.concurrency,
    )
    report = asyncio.run(
        client.pull_model(
            ref=args.ref,
            seed_peers=args.peer,
            attestation=token,
            output_dir=Path(args.output) if args.output else None,
        )
    )
    print(
        json.dumps(
            {
                "model_id": report.model_id,
                "merkle_root": report.merkle_root,
                "output_dir": str(report.output_dir),
                "total_chunks": report.total_chunks,
                "downloaded_chunks": report.downloaded_chunks,
                "cached_chunks": report.cached_chunks,
                "peers_used": report.peers_used,
                "quarantined_peers": report.quarantined_peers,
                "tier": report.tier.value,
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    manifest = store.get_manifest(args.ref)
    ok, errors = store.verify_manifest(manifest, check_chunks_present=not args.manifest_only)
    print(json.dumps({"model_id": manifest.metadata.model_id, "merkle_root": manifest.merkle_root, "valid": ok, "errors": errors}, indent=2))
    return 0 if ok else 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policy(args.policy)
    manifest = store.get_manifest(args.ref)
    decision = evaluate_manifest(manifest, policy, TransferAction.DOWNLOAD)
    print(
        json.dumps(
            {
                "manifest": manifest.to_dict(),
                "policy_decision": decision.to_dict(),
            },
            indent=2,
        )
    )
    return 0


def _cmd_path(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    manifest = store.get_manifest(args.ref)
    out = store.model_output_dir(manifest.metadata.model_id)
    if not out.exists():
        out = store.assemble_model(manifest)
    print(str(out))
    return 0


def _cmd_policy(args: argparse.Namespace) -> int:
    if args.policy_cmd == "list":
        print(json.dumps({"policies": list_bundled_policies()}, indent=2))
        return 0
    if args.policy_cmd == "show":
        pol = load_policy(args.name)
        print(json.dumps(pol.to_dict(), indent=2))
        return 0
    return 1


def _cmd_attest(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    reg_path = store.state_dir / "trusted_issuers.json"
    registry = TrustedIssuerRegistry.load(reg_path)

    if args.attest_cmd == "mint-dev":
        kp = _load_or_create_keypair(store.state_dir / f"iap_{args.issuer}_{args.key_id}.json")
        iap = LocalEd25519IAP(issuer_id=args.issuer, key_id=args.key_id, keypair=kp)
        registry.add_key(iap.trusted_key)
        registry.save(reg_path)
        token = iap.issue_token(
            subject_secret=args.subject_handle,
            scopes=tuple(TransferAction(s) for s in args.scope),
            assurance_level=AssuranceLevel(args.assurance),
            jurisdiction_cleared=not args.denied_jurisdiction,
            ttl_seconds=args.ttl,
        )
        encoded = json.dumps(token.to_dict(), indent=2) + "\n"
        if args.out:
            Path(args.out).write_text(encoded, encoding="utf-8")
        print(encoded, end="")
        return 0

    if args.attest_cmd == "trust-add":
        registry.add_key(
            TrustedIssuerKey(
                issuer_id=args.issuer,
                key_id=args.key_id,
                public_key_b64=args.public_key,
                description=args.description,
            )
        )
        registry.save(reg_path)
        print(json.dumps({"trusted": True, "issuer_id": args.issuer, "key_id": args.key_id}, indent=2))
        return 0

    if args.attest_cmd == "verify":
        token = ComplianceAttestationToken.from_dict(json.loads(Path(args.token_file).read_text(encoding="utf-8")))
        verify_attestation_token(
            token=token,
            registry=registry,
            required_action=TransferAction(args.action),
            minimum_assurance=AssuranceLevel(args.min_assurance),
        )
        print(json.dumps({"valid": True, "token_id": token.token_id, "issuer_id": token.issuer_id}, indent=2))
        return 0

    return 1


def _cmd_receipts(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    ledger = ReceiptLedger(store.state_dir / "receipts.jsonl")
    valid, msg = ledger.verify_chain()
    print(
        json.dumps(
            {
                "valid": valid,
                "message": msg,
                "receipts": [r.to_dict() for r in ledger.list_receipts(limit=args.limit)],
            },
            indent=2,
        )
    )
    return 0 if valid else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policy(args.policy)
    registry = TrustedIssuerRegistry.load(store.state_dir / "trusted_issuers.json")
    ledger = ReceiptLedger(store.state_dir / "receipts.jsonl")
    node = SwarmNode(
        store=store,
        policy=policy,
        trusted_issuers=registry,
        ledger=ledger,
        known_peers=args.peer,
        host=args.host,
        port=args.port,
    )

    async def _run() -> None:
        url = await node.start()
        print(f"Hiding Face P2P node listening at {url} (policy={policy.policy_id})", flush=True)
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            pass
        finally:
            await node.stop()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass
    return 0


DONATION_EVM_ADDRESS = "0x243eeB1ae280044bcAA675185f1907477dfFd6a5"


def _cmd_provide(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policy(args.policy)
    registry = TrustedIssuerRegistry.load(store.state_dir / "trusted_issuers.json")
    ledger = ReceiptLedger(store.state_dir / "receipts.jsonl")
    provider_key = _load_or_create_keypair(store.state_dir / "provider_key.json")

    backend = (
        EchoTestBackend()
        if args.backend == "echo"
        else OpenAICompatibleBackend(
            base_url=args.upstream_url,
            api_key=args.upstream_api_key,
            upstream_model_override=args.upstream_model,
        )
    )

    pricing: PricingSchedule | None = None
    verifier = None
    if args.price_per_1k > 0 or args.min_price > 0:
        if not args.payout_address:
            raise ValueError("Paid inference requires --payout-address (0x... EVM address).")
        pricing = PricingSchedule(
            recipient_address=args.payout_address,
            asset=args.asset,
            chain_id=args.chain_id,
            price_per_1k_tokens_atomic=args.price_per_1k,
            min_request_atomic=args.min_price,
            token_contract=args.token_contract,
        )
        if args.rpc_url:
            verifier = EvmJsonRpcVerifier(rpc_url=args.rpc_url, min_confirmations=args.min_confirmations)
        elif args.allow_vouchers:
            verifier = SignedVoucherVerifier(allow_any_valid_key=True)
        else:
            raise ValueError("Paid inference requires --rpc-url for on-chain verification or --allow-vouchers.")

    node = InferenceNode(
        store=store,
        policy=policy,
        backend=backend,
        pricing=pricing,
        payment_verifier=verifier,
        trusted_issuers=registry,
        ledger=ledger,
        provider_key=provider_key,
        host=args.host,
        port=args.port,
    )

    async def _run() -> None:
        url = await node.start()
        price_desc = "free" if pricing is None else f"{pricing.price_per_1k_tokens_atomic} {pricing.asset} atomic/1k tok -> {pricing.recipient_address}"
        print(f"Hiding Face inference provider listening at {url} (policy={policy.policy_id}, pricing={price_desc})", flush=True)
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            pass
        finally:
            await node.stop()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_quote(args: argparse.Namespace) -> int:
    client = InferenceClient(proxy_url=args.proxy)
    inv = asyncio.run(client.quote(args.provider, args.model, max_tokens=args.max_tokens))
    if inv is None:
        print(json.dumps({"free": True, "model_id": args.model}, indent=2))
        return 0
    out = json.dumps(inv.to_dict(), indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
    print(out, end="")
    return 0


def _cmd_infer(args: argparse.Namespace) -> int:
    token: ComplianceAttestationToken | None = None
    if args.attestation:
        token = ComplianceAttestationToken.from_dict(json.loads(Path(args.attestation).read_text(encoding="utf-8")))

    proof: CryptoPaymentProof | None = None
    if args.payment_proof:
        proof = CryptoPaymentProof.from_dict(json.loads(Path(args.payment_proof).read_text(encoding="utf-8")))
    elif args.tx_hash and args.invoice:
        inv = InferenceInvoice.from_dict(json.loads(Path(args.invoice).read_text(encoding="utf-8")))
        proof = create_onchain_tx_proof(inv, args.tx_hash)

    client = InferenceClient(proxy_url=args.proxy)
    req = InferenceRequest(
        model_id=args.model,
        prompt=args.prompt,
        max_tokens=args.max_tokens,
        temperature=args.temperature,
        system_prompt=args.system,
    )
    try:
        resp = asyncio.run(client.infer(args.provider, req, attestation=token, payment_proof=proof))
        print(json.dumps(resp.to_dict(), indent=2))
        return 0
    except PaymentRequiredError as exc:
        out = {"error": "PAYMENT_REQUIRED", "message": str(exc)}
        if exc.invoice is not None:
            out["invoice"] = exc.invoice.to_dict()
        print(json.dumps(out, indent=2))
        return 2


def _cmd_donate(args: argparse.Namespace) -> int:
    info = {
        "project": "Hiding Face",
        "purpose": "Voluntary legal maintenance, compliance tracking, and open-source upkeep of the Hiding Face framework only. No hosted models, relays, or services are sold or granted.",
        "evm_address": DONATION_EVM_ADDRESS,
        "networks": ["Ethereum", "Base", "Arbitrum", "Optimism", "Polygon"],
        "ethereum_uri": f"ethereum:{DONATION_EVM_ADDRESS}",
        "etherscan_url": f"https://etherscan.io/address/{DONATION_EVM_ADDRESS}",
    }
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(f"Hiding Face Framework Legal Maintenance Address (ETH / USDC / EVM): {DONATION_EVM_ADDRESS}")
        print(f"Purpose:    {info['purpose']}")
        print(f"Networks:   {', '.join(info['networks'])}")
        print(f"Wallet URI: {info['ethereum_uri']}")
        print(f"Explorer:   {info['etherscan_url']}")
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    server = LocalConsoleServer(store=store, policy_name=args.policy, host=args.host, port=args.port)
    url = server.start()
    print(f"Hiding Face local console running at {url} (Ctrl+C to stop)", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hidingface",
        description="Decentralized, TRACE-compliant AI model distribution with zero PII on peers.",
    )
    parser.add_argument("--data-dir", default=None, help="Override local cache/store directory.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pub = sub.add_parser("publish", help="Pack, verify weight safety, and content-address a model.")
    p_pub.add_argument("source", help="Path to safe model file (.gguf/.safetensors/.onnx) or directory.")
    p_pub.add_argument("--id", required=True, help="Model ID (for example local/llama-8b).")
    p_pub.add_argument("--origin", required=True, help="ISO-2 origin country code (for example US, FR, DE).")
    p_pub.add_argument("--params", type=float, required=True, help="Parameter count in billions.")
    p_pub.add_argument("--flops", type=float, default=None, help="Optional training compute exponent (log10 FLOPs).")
    p_pub.add_argument("--license", default="Apache-2.0", help="SPDX license identifier.")
    p_pub.add_argument("--version", default="1.0.0", help="Model version string.")
    p_pub.add_argument("--category", action="append", default=[], help="Optional category tag (repeatable).")
    p_pub.add_argument("--description", default="", help="Short model description.")
    p_pub.add_argument("--policy", default=DEFAULT_POLICY_NAME, help="Policy rulepack name or JSON path.")
    p_pub.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE, help="Chunk size in bytes.")
    p_pub.add_argument("--sign", action="store_true", help="Sign manifest with local Ed25519 publisher key.")
    p_pub.set_defaults(func=_cmd_publish)

    p_pull = sub.add_parser("pull", help="Pull and verify a model from P2P swarm peers.")
    p_pull.add_argument("ref", help="Model ID or 64-char SHA-256 Merkle root.")
    p_pull.add_argument("--peer", action="append", required=True, help="Seed peer URL (repeatable).")
    p_pull.add_argument("--attestation", default=None, help="Path to zero-PII ComplianceAttestationToken JSON.")
    p_pull.add_argument("--policy", default=DEFAULT_POLICY_NAME, help="Local policy rulepack name or path.")
    p_pull.add_argument("--output", default=None, help="Optional directory to assemble model files into.")
    p_pull.add_argument("--proxy", default=None, help="Optional SOCKS5h proxy (for example socks5h://127.0.0.1:9050).")
    p_pull.add_argument("--concurrency", type=int, default=4, help="Parallel chunk workers.")
    p_pull.set_defaults(func=_cmd_pull)

    p_ver = sub.add_parser("verify", help="Verify manifest signature, Merkle root, and chunk hashes.")
    p_ver.add_argument("ref", help="Model ID or Merkle root.")
    p_ver.add_argument("--manifest-only", action="store_true", help="Skip checking chunk blobs on disk.")
    p_ver.set_defaults(func=_cmd_verify)

    p_ins = sub.add_parser("inspect", help="Inspect manifest metadata and compliance classification.")
    p_ins.add_argument("ref", help="Model ID or Merkle root.")
    p_ins.add_argument("--policy", default=DEFAULT_POLICY_NAME, help="Policy rulepack name or path.")
    p_ins.set_defaults(func=_cmd_inspect)

    p_path = sub.add_parser("path", help="Print local assembled directory path for a model (for llama.cpp/Ollama).")
    p_path.add_argument("ref", help="Model ID or Merkle root.")
    p_path.set_defaults(func=_cmd_path)

    p_pol = sub.add_parser("policy", help="Inspect adaptive compliance policy rulepacks.")
    pol_sub = p_pol.add_subparsers(dest="policy_cmd", required=True)
    pol_sub.add_parser("list", help="List bundled policy rulepacks.")
    p_pol_show = pol_sub.add_parser("show", help="Print a policy rulepack as JSON.")
    p_pol_show.add_argument("name", nargs="?", default=DEFAULT_POLICY_NAME)
    p_pol.set_defaults(func=_cmd_policy)

    p_att = sub.add_parser("attest", help="Manage zero-PII Compliance Attestation Tokens and trusted IAP keys.")
    att_sub = p_att.add_subparsers(dest="attest_cmd", required=True)
    p_mint = att_sub.add_parser("mint-dev", help="Mint a local dev/test Ed25519 zero-PII attestation token.")
    p_mint.add_argument("--issuer", default="local-dev-iap")
    p_mint.add_argument("--key-id", default="k1")
    p_mint.add_argument("--subject-handle", required=True, help="Opaque local handle (salted/blinded before signing; never stored).")
    p_mint.add_argument("--scope", action="append", default=["download", "upload"])
    p_mint.add_argument("--assurance", default="kyc_l1", choices=["kyc_l1", "kyc_l2", "institutional"])
    p_mint.add_argument("--ttl", type=int, default=3600)
    p_mint.add_argument("--denied-jurisdiction", action="store_true")
    p_mint.add_argument("--out", default=None, help="Optional file path to save the token JSON.")

    p_trust = att_sub.add_parser("trust-add", help="Trust a regulated IAP Ed25519 public key.")
    p_trust.add_argument("--issuer", required=True)
    p_trust.add_argument("--key-id", required=True)
    p_trust.add_argument("--public-key", required=True)
    p_trust.add_argument("--description", default="")

    p_aver = att_sub.add_parser("verify", help="Verify an attestation token against the local trusted issuer registry.")
    p_aver.add_argument("token_file")
    p_aver.add_argument("--action", default="download", choices=["download", "upload"])
    p_aver.add_argument("--min-assurance", default="kyc_l1", choices=["kyc_l1", "kyc_l2", "institutional"])
    p_att.set_defaults(func=_cmd_attest)

    p_rcpt = sub.add_parser("receipts", help="Verify and list the zero-PII hash-chained compliance receipt ledger.")
    p_rcpt.add_argument("--limit", type=int, default=50)
    p_rcpt.set_defaults(func=_cmd_receipts)

    p_srv = sub.add_parser("serve", help="Run a decentralized P2P weight swarm peer node.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=7744)
    p_srv.add_argument("--policy", default=DEFAULT_POLICY_NAME)
    p_srv.add_argument("--peer", action="append", default=[], help="Known peer URLs advertised over PEX.")
    p_srv.set_defaults(func=_cmd_serve)

    p_prov = sub.add_parser("provide", help="Provide P2P model inference to peers (free or paid with EVM crypto).")
    p_prov.add_argument("--host", default="127.0.0.1")
    p_prov.add_argument("--port", type=int, default=7755)
    p_prov.add_argument("--policy", default=DEFAULT_POLICY_NAME)
    p_prov.add_argument("--backend", default="openai", choices=["openai", "echo"], help="Inference backend adapter.")
    p_prov.add_argument("--upstream-url", default="http://127.0.0.1:8080", help="OpenAI-compatible server (llama-server/Ollama/vLLM).")
    p_prov.add_argument("--upstream-api-key", default="", help="Optional API key for upstream server.")
    p_prov.add_argument("--upstream-model", default=None, help="Optional upstream model name override.")
    p_prov.add_argument("--payout-address", default="", help="Provider EVM address (0x...) to receive ETH/USDC payments.")
    p_prov.add_argument("--asset", default="USDC", choices=["ETH", "USDC"])
    p_prov.add_argument("--chain-id", type=int, default=8453, help="EVM chain ID (8453=Base, 1=Ethereum, 42161=Arbitrum, 10=Optimism, 137=Polygon).")
    p_prov.add_argument("--price-per-1k", type=int, default=0, help="Atomic units per 1,000 max_tokens (USDC=6 decimals, ETH=wei).")
    p_prov.add_argument("--min-price", type=int, default=0, help="Minimum atomic units per request.")
    p_prov.add_argument("--token-contract", default="", help="Optional custom ERC-20 contract address.")
    p_prov.add_argument("--rpc-url", default="", help="EVM JSON-RPC endpoint for verifying on-chain payments.")
    p_prov.add_argument("--min-confirmations", type=int, default=1)
    p_prov.add_argument("--allow-vouchers", action="store_true", help="Accept Ed25519 signed payment-channel vouchers.")
    p_prov.set_defaults(func=_cmd_provide)

    p_quote = sub.add_parser("quote", help="Request an Ed25519-signed crypto inference quote from a peer.")
    p_quote.add_argument("model", help="Model ID or Merkle root.")
    p_quote.add_argument("--provider", required=True, help="Provider peer URL.")
    p_quote.add_argument("--max-tokens", type=int, default=256)
    p_quote.add_argument("--proxy", default=None, help="Optional SOCKS5h/Tor proxy URL.")
    p_quote.add_argument("--out", default=None, help="Save signed invoice JSON to file.")
    p_quote.set_defaults(func=_cmd_quote)

    p_inf = sub.add_parser("infer", help="Run inference on a remote P2P provider peer (with optional crypto payment proof).")
    p_inf.add_argument("model", help="Model ID or Merkle root.")
    p_inf.add_argument("--provider", required=True, help="Provider peer URL.")
    p_inf.add_argument("--prompt", required=True, help="Prompt text.")
    p_inf.add_argument("--system", default="", help="Optional system prompt.")
    p_inf.add_argument("--max-tokens", type=int, default=256)
    p_inf.add_argument("--temperature", type=float, default=0.2)
    p_inf.add_argument("--attestation", default=None, help="Zero-PII ComplianceAttestationToken JSON (for covered models).")
    p_inf.add_argument("--invoice", default=None, help="Saved invoice JSON (pair with --tx-hash).")
    p_inf.add_argument("--tx-hash", default=None, help="Confirmed EVM transaction hash paying the invoice.")
    p_inf.add_argument("--payment-proof", default=None, help="Path to CryptoPaymentProof JSON.")
    p_inf.add_argument("--proxy", default=None, help="Optional SOCKS5h/Tor proxy URL.")
    p_inf.set_defaults(func=_cmd_infer)

    p_ui = sub.add_parser("ui", help="Start the local Hiding Face web console (127.0.0.1 only).")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8768)
    p_ui.add_argument("--policy", default=DEFAULT_POLICY_NAME)
    p_ui.set_defaults(func=_cmd_ui)

    p_don = sub.add_parser("donate", help="Show the verified crypto donation address for Hiding Face.")
    p_don.add_argument("--json", action="store_true", help="Output donation details as JSON.")
    p_don.set_defaults(func=_cmd_donate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
