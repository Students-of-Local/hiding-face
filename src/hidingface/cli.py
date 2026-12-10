"""Command-line interface for Hiding Face (`hidingface` / `hf-hide`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from hidingface.attestation import (
    LocalEd25519IAP,
    ReceiptLedger,
    TrustedIssuerKey,
    TrustedIssuerRegistry,
    verify_attestation_token,
)
from hidingface.crypto import KeyPair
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


def _cmd_donate(args: argparse.Namespace) -> int:
    info = {
        "project": "Hiding Face",
        "evm_address": DONATION_EVM_ADDRESS,
        "networks": ["Ethereum", "Base", "Arbitrum", "Optimism", "Polygon"],
        "ethereum_uri": f"ethereum:{DONATION_EVM_ADDRESS}",
        "etherscan_url": f"https://etherscan.io/address/{DONATION_EVM_ADDRESS}",
    }
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(f"Support Hiding Face (ETH / USDC / EVM): {DONATION_EVM_ADDRESS}")
        print(f"Networks: {', '.join(info['networks'])}")
        print(f"Wallet URI: {info['ethereum_uri']}")
        print(f"Explorer:   {info['etherscan_url']}")
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    server = LocalConsoleServer(store=store, policy_name=args.policy, host=args.host, port=args.port)
    url = server.start()
    print(f"Hiding Face local console running at {url} (Ctrl+C to stop)", flush=True)
    try:
        threading_stop = asyncio.new_event_loop()
        threading_stop.run_forever()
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

    p_srv = sub.add_parser("serve", help="Run a decentralized P2P swarm peer node.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=7744)
    p_srv.add_argument("--policy", default=DEFAULT_POLICY_NAME)
    p_srv.add_argument("--peer", action="append", default=[], help="Known peer URLs advertised over PEX.")
    p_srv.set_defaults(func=_cmd_serve)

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
