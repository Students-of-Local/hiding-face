"""Command-line interface for Hiding Face (`hidf` / `hidingface`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import threading
from pathlib import Path

from hidingface.amorphous import AmorphousSecurityGate
from hidingface.arsi import (
    ArsiExperimentLedger,
    ArsiObjectionRegistry,
    ArsiTaskBoard,
    ArsiTaskKind,
    courage_polyglot_curriculum,
    list_courage_profiles,
)
from hidingface.attestation import (
    LocalEd25519IAP,
    ReceiptLedger,
    RevocationList,
    TrustedIssuerKey,
    TrustedIssuerRegistry,
    verify_attestation_token,
)
from hidingface.catalog import ModelTrustRegistry, auto_group_manifests
from hidingface.ci import UltrafastCIRunner, collect_repo_source_files
from hidingface.ci_mesh import PrivateCIMeshClient, PrivateCIVerifier, sync_vcs_from_peers
from hidingface.compute import ComputeMeshRegistry, OperatorSchedulePolicy, create_compute_offer
from hidingface.crypto import (
    DEFAULT_HASH_ALG,
    DEFAULT_SIG_ALG,
    KeyPair,
    supported_hash_algorithms,
    supported_signature_algorithms,
)
from hidingface.e2ee import (
    HybridKemKeyPair,
    LocalEncryptedVault,
    decrypt_file_from_peer,
    encrypt_file_for_peer,
)
from hidingface.gossip import (
    PeerGossipTable,
    gossip_sync_round,
    sign_peer_announcement,
)
from hidingface.inference import (
    EchoTestBackend,
    InferenceClient,
    InferenceNode,
    InferenceRequest,
    OpenAICompatibleBackend,
    PaymentRequiredError,
)
from hidingface.integrations import (
    HidingFaceMcpServer,
    LocalOpenAIGateway,
    install_git_hook,
    resolve_model,
)
from hidingface.payments import (
    CryptoPaymentProof,
    EvmJsonRpcVerifier,
    InferenceInvoice,
    PaymentVerifier,
    PricingSchedule,
    SignedVoucherVerifier,
    create_onchain_tx_proof,
)
from hidingface.policy import (
    DEFAULT_POLICY_NAME,
    evaluate_manifest,
    list_bundled_policies,
    load_policies,
    load_policy,
)
from hidingface.reputation import (
    PseudonymLeaderboard,
    SeederIdentity,
    TrustNotary,
    change_mask,
)
from hidingface.runtime import PiHarnessRuntime
from hidingface.scanner import scan_artifact_deep
from hidingface.store import DEFAULT_CHUNK_SIZE, ModelStore
from hidingface.swarm import SwarmClient, SwarmNode
from hidingface.swarms import SwarmCoordinator, SwarmKind
from hidingface.training import TrainingProvenance, TrainingPublisher
from hidingface.vcs import GENESIS_PARENT, HidingFaceVCS, build_commit
from hidingface.types import (
    AssuranceLevel,
    ComplianceAttestationToken,
    ModelMetadata,
    TransferAction,
)
from hidingface.ui import LocalConsoleServer


def _load_or_create_keypair(path: Path, sig_alg: str = DEFAULT_SIG_ALG) -> KeyPair:
    alg = sig_alg.strip().lower()
    target = path if alg == DEFAULT_SIG_ALG else path.with_name(f"{path.stem}_{alg.replace('+', '_')}{path.suffix}")
    if target.is_file():
        data = json.loads(target.read_text(encoding="utf-8"))
        return KeyPair(
            private_key_b64=data["private_key_b64"],
            public_key_b64=data["public_key_b64"],
            sig_alg=str(data.get("sig_alg", alg)),
        )
    kp = KeyPair.generate(sig_alg=alg)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(
            {
                "private_key_b64": kp.private_key_b64,
                "public_key_b64": kp.public_key_b64,
                "sig_alg": kp.sig_alg,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    target.chmod(0o600)
    return kp


def _cmd_publish(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policies(args.policy or [DEFAULT_POLICY_NAME])
    signing_key = (
        _load_or_create_keypair(store.state_dir / "publisher_key.json", sig_alg=args.sig_alg)
        if args.sign
        else None
    )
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
        hash_alg=args.hash_alg,
    )
    decision = evaluate_manifest(manifest, policy, TransferAction.UPLOAD)
    out = {
        "model_id": manifest.metadata.model_id,
        "merkle_root": manifest.merkle_root,
        "hash_alg": manifest.hash_alg,
        "sig_alg": manifest.sig_alg,
        "total_bytes": manifest.total_bytes,
        "total_chunks": manifest.total_chunks,
        "signed": bool(manifest.signature),
        "compliance": decision.to_dict(),
    }
    print(json.dumps(out, indent=2))
    return 0


def _cmd_pull(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policies(args.policy or [DEFAULT_POLICY_NAME])
    revocations = RevocationList.load(store.state_dir / "revocations.json")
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
        revocations=revocations,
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
    revocations = RevocationList.load(store.state_dir / "revocations.json")
    manifest = store.get_manifest(args.ref)
    ok, errors = store.verify_manifest(
        manifest, check_chunks_present=not args.manifest_only, revocations=revocations
    )
    print(json.dumps({"model_id": manifest.metadata.model_id, "merkle_root": manifest.merkle_root, "valid": ok, "errors": errors}, indent=2))
    return 0 if ok else 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policies(args.policy or [DEFAULT_POLICY_NAME])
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
    if args.policy_cmd == "compose":
        pol = load_policies(args.names)
        print(json.dumps(pol.to_dict(), indent=2))
        return 0
    return 1


def _cmd_attest(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    reg_path = store.state_dir / "trusted_issuers.json"
    registry = TrustedIssuerRegistry.load(reg_path)

    if args.attest_cmd == "mint-dev":
        kp = _load_or_create_keypair(
            store.state_dir / f"iap_{args.issuer}_{args.key_id}.json",
            sig_alg=args.sig_alg,
        )
        iap = LocalEd25519IAP(issuer_id=args.issuer, key_id=args.key_id, keypair=kp)
        registry.add_key(iap.trusted_key)
        registry.save(reg_path)
        token = iap.issue_token(
            subject_secret=args.subject_handle,
            scopes=tuple(TransferAction(s) for s in args.scope),
            assurance_level=AssuranceLevel(args.assurance),
            jurisdiction_cleared=not args.denied_jurisdiction,
            ttl_seconds=args.ttl,
            commitment_hash_alg=args.commitment_hash_alg,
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
        revocations = RevocationList.load(store.state_dir / "revocations.json")
        token = ComplianceAttestationToken.from_dict(json.loads(Path(args.token_file).read_text(encoding="utf-8")))
        verify_attestation_token(
            token=token,
            registry=registry,
            required_action=TransferAction(args.action),
            minimum_assurance=AssuranceLevel(args.min_assurance),
            revocations=revocations,
        )
        print(json.dumps({"valid": True, "token_id": token.token_id, "issuer_id": token.issuer_id}, indent=2))
        return 0

    if args.attest_cmd == "revoke":
        rev_path = store.state_dir / "revocations.json"
        revocations = RevocationList.load(rev_path)
        if args.token_id:
            revocations.revoke_token(args.token_id)
        if args.issuer:
            revocations.revoke_issuer_key(args.issuer, args.key_id)
        if args.publisher:
            revocations.revoke_publisher(args.publisher)
        revocations.save(rev_path)
        print(json.dumps(revocations.to_dict(), indent=2))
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
    policy = load_policies(args.policy or [DEFAULT_POLICY_NAME])
    registry = TrustedIssuerRegistry.load(store.state_dir / "trusted_issuers.json")
    ledger = ReceiptLedger(store.state_dir / "receipts.jsonl")
    revocations = RevocationList.load(store.state_dir / "revocations.json")
    ci_verifier = None
    if getattr(args, "enable_ci_verifier", False):
        ci_key = _load_or_create_keypair(store.state_dir / "ci_verifier_key.json", sig_alg=args.sig_alg)
        kem_path = store.state_dir / "kem_keypair.json"
        kem_kp = HybridKemKeyPair.load(kem_path) if kem_path.is_file() else HybridKemKeyPair.generate()
        if not kem_path.is_file():
            kem_kp.save(kem_path)
        ci_verifier = PrivateCIVerifier(
            verifier_id=args.verifier_id,
            signing_key=ci_key,
            kem_keypair=kem_kp,
            schedule_path=store.state_dir / "schedule.json",
        )
    node = SwarmNode(
        store=store,
        policy=policy,
        trusted_issuers=registry,
        ledger=ledger,
        revocations=revocations,
        ci_verifier=ci_verifier,
        enforce_anti_leech=args.anti_leech,
        free_bootstrap_chunks=args.free_bootstrap_chunks,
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
    policy = load_policies(args.policy or [DEFAULT_POLICY_NAME])
    registry = TrustedIssuerRegistry.load(store.state_dir / "trusted_issuers.json")
    ledger = ReceiptLedger(store.state_dir / "receipts.jsonl")
    revocations = RevocationList.load(store.state_dir / "revocations.json")
    provider_key = _load_or_create_keypair(
        store.state_dir / "provider_key.json", sig_alg=args.sig_alg
    )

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
    verifier: PaymentVerifier | None = None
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
        revocations=revocations,
        provider_key=provider_key,
        require_encrypted_requests=args.require_e2ee,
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
        resp = asyncio.run(
            client.infer(args.provider, req, attestation=token, payment_proof=proof, encrypted=args.encrypt)
        )
        print(json.dumps(resp.to_dict(), indent=2))
        return 0
    except PaymentRequiredError as exc:
        out_err: dict[str, object] = {"error": "PAYMENT_REQUIRED", "message": str(exc)}
        if exc.invoice is not None:
            out_err["invoice"] = exc.invoice.to_dict()
        print(json.dumps(out_err, indent=2))
        return 2


def _cmd_train_publish(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policies(args.policy or [DEFAULT_POLICY_NAME])
    signing_key = (
        _load_or_create_keypair(store.state_dir / "publisher_key.json", sig_alg=args.sig_alg)
        if args.sign
        else None
    )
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
    mask_path = store.state_dir / "seeder_mask.json"
    trainer_mask_id = SeederIdentity.load(mask_path).mask_id if mask_path.is_file() else ""
    provenance = TrainingProvenance(
        base_model_merkle_root=args.base_root,
        training_steps=args.steps,
        dataset_digest=args.dataset_digest,
        framework=args.framework,
        reproducible_seed=args.seed,
        trainer_mask_id=trainer_mask_id,
    )
    publisher = TrainingPublisher(store=store, policy=policy)
    result = publisher.publish_checkpoint(
        checkpoint_path=Path(args.checkpoint),
        metadata=meta,
        provenance=provenance,
        signing_key=signing_key,
        chunk_size=args.chunk_size,
        hash_alg=args.hash_alg,
    )
    print(json.dumps(result.to_dict(), indent=2))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.target).expanduser().resolve()
    files = [target] if target.is_file() else [p for p in sorted(target.rglob("*")) if not p.is_dir()]
    reports = [scan_artifact_deep(f) for f in files]
    all_safe = all(r.safe for r in reports)
    print(json.dumps({"safe": all_safe, "files_scanned": len(reports), "reports": [r.to_dict() for r in reports]}, indent=2))
    return 0 if all_safe else 1


def _cmd_mask(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    mask_path = store.state_dir / "seeder_mask.json"
    lb = PseudonymLeaderboard(store.state_dir / "leaderboard.json")

    if args.mask_cmd == "init":
        ident = SeederIdentity.create(pseudonym=args.pseudonym, sig_alg=args.sig_alg)
        ident.save(mask_path)
        lb.register_mask(ident)
        print(json.dumps(ident.public_summary(), indent=2))
        return 0

    if args.mask_cmd == "show":
        if not mask_path.is_file():
            raise FileNotFoundError("No local seeder mask initialized yet. Run `hidf mask init --pseudonym <name>`.")
        ident = SeederIdentity.load(mask_path)
        entry = lb.get_entry(ident.mask_id)
        out = ident.public_summary()
        if entry is not None:
            out["trust_score"] = entry.trust_score
            out["verified_chunks_seeded"] = entry.verified_chunks_seeded
        print(json.dumps(out, indent=2))
        return 0

    if args.mask_cmd == "change":
        if not mask_path.is_file():
            raise FileNotFoundError("No local seeder mask initialized yet. Run `hidf mask init --pseudonym <name>`.")
        ident = SeederIdentity.load(mask_path)
        notary_kp = _load_or_create_keypair(store.state_dir / "local_notary_key.json", sig_alg=args.sig_alg or ident.keypair.sig_alg)
        notary = TrustNotary(notary_id="local-notary", keypair=notary_kp)
        rotated, cert = change_mask(
            identity=ident,
            new_pseudonym=args.pseudonym,
            notary=notary,
            leaderboard=lb,
            sig_alg=args.sig_alg,
            delay_seconds=args.delay_seconds,
        )
        rotated.save(mask_path)
        print(
            json.dumps(
                {
                    "rotated": True,
                    "history_wiped": True,
                    "new_mask": rotated.public_summary(),
                    "quantized_trust_carried": cert.quantized_trust_score,
                    "spent_nullifier": cert.spent_nullifier,
                },
                indent=2,
            )
        )
        return 0
    return 1


def _cmd_leaderboard(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    lb = PseudonymLeaderboard(store.state_dir / "leaderboard.json")
    print(json.dumps({"zero_pii": True, "entries": [e.to_dict() for e in lb.ranked(limit=args.limit)]}, indent=2))
    return 0


def _cmd_security_audit(args: argparse.Namespace) -> int:
    gate = AmorphousSecurityGate(seed_hex=args.seed or None)
    res = gate.run_all(iterations=args.iterations)
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.passed else 1


def _cmd_vcs(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    vcs = HidingFaceVCS(store.state_dir / "vcs")
    if args.vcs_cmd == "status":
        if not vcs.is_initialized():
            print(json.dumps({"initialized": False, "head": None, "commits": 0}, indent=2))
            return 0
        print(
            json.dumps(
                {
                    "initialized": True,
                    "head": vcs.head,
                    "commits": len(vcs.list_commits()),
                    "governance": vcs.governance.to_dict(),
                },
                indent=2,
            )
        )
        return 0
    if args.vcs_cmd == "sync":
        res = asyncio.run(sync_vcs_from_peers(vcs, args.peer, proxy_url=args.proxy))
        print(json.dumps(res, indent=2))
        return 0
    return 1


def _cmd_compute(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    mesh = ComputeMeshRegistry(store.state_dir / "compute_mesh.json")
    if args.compute_cmd == "offer":
        kp = _load_or_create_keypair(store.state_dir / "compute_provider_key.json", sig_alg=args.sig_alg)
        mask_path = store.state_dir / "seeder_mask.json"
        mask_id = SeederIdentity.load(mask_path).mask_id if mask_path.is_file() else f"mask_{kp.fingerprint}"
        offer = create_compute_offer(
            provider_mask_id=mask_id,
            provider_key=kp,
            endpoint_url=args.endpoint,
            accelerator=args.accelerator,
            max_vram_gb=args.vram_gb,
            max_gpu_percent=args.gpu_percent,
            roles=tuple(args.role),
            payout_address=args.payout_address,
            asset=args.asset,
            chain_id=args.chain_id,
            price_per_gpu_minute_atomic=args.price_per_min,
        )
        mesh.register_offer(offer)
        print(json.dumps(offer.to_dict(), indent=2))
        return 0
    if args.compute_cmd == "list":
        print(
            json.dumps(
                {
                    "offers": [o.to_dict() for o in mesh.list_offers()],
                    "jobs": [j.to_dict() for j in mesh.list_jobs()],
                },
                indent=2,
            )
        )
        return 0
    return 1


def _cmd_arsi(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    board = ArsiTaskBoard(store.state_dir / "arsi_tasks.json")
    if args.arsi_cmd == "courage":
        print(
            json.dumps(
                {
                    "family": "Courage",
                    "modality": "text-only",
                    "hosted_weights_in_repo": 0,
                    "polyglot_mastery": courage_polyglot_curriculum(),
                    "variants": [p.to_dict() for p in list_courage_profiles()],
                },
                indent=2,
            )
        )
        return 0
    if args.arsi_cmd == "objections":
        reg = ArsiObjectionRegistry(store.state_dir / "arsi_objections.json")
        print(json.dumps({"objections": [o.to_dict() for o in reg.list_objections()]}, indent=2))
        return 0
    if args.arsi_cmd == "ledger":
        ledger = ArsiExperimentLedger(store.state_dir / "arsi_experiments.jsonl")
        valid, msg = ledger.verify_chain()
        print(
            json.dumps(
                {"valid": valid, "message": msg, "entries": ledger.list_entries()},
                indent=2,
            )
        )
        return 0 if valid else 1
    if args.arsi_cmd == "tasks":
        print(json.dumps({"tasks": [t.to_dict() for t in board.list_tasks()]}, indent=2))
        return 0
    if args.arsi_cmd == "post-task":
        task = board.create_task(
            kind=ArsiTaskKind(args.kind),
            title=args.title,
            description=args.description,
            target_commit_hash=args.target_commit,
            min_speedup_ratio=args.min_speedup,
            min_amorphous_iterations=args.min_amorphous,
            bounty_atomic=args.bounty,
        )
        print(json.dumps(task.to_dict(), indent=2))
        return 0
    return 1


def _cmd_e2ee(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    kem_path = store.state_dir / "kem_keypair.json"
    if args.e2ee_cmd == "keygen":
        kp = HybridKemKeyPair.generate(kem_alg=args.kem_alg or None)
        kp.save(kem_path)
        print(json.dumps({"kem_alg": kp.kem_alg, "fingerprint": kp.fingerprint, "public_key_b64": kp.public_key_b64}, indent=2))
        return 0
    if args.e2ee_cmd == "encrypt-file":
        res = encrypt_file_for_peer(
            source_path=Path(args.source),
            dest_envelope_path=Path(args.out),
            recipient_public_key_b64=args.recipient_pubkey,
            recipient_kem_alg=args.kem_alg,
            purpose=args.purpose,
        )
        print(json.dumps(res, indent=2))
        return 0
    if args.e2ee_cmd == "decrypt-file":
        kp = HybridKemKeyPair.load(kem_path)
        out = decrypt_file_from_peer(Path(args.envelope), kp, Path(args.out_dir), purpose=args.purpose)
        print(json.dumps({"decrypted_path": str(out)}, indent=2))
        return 0
    if args.e2ee_cmd == "vault-put":
        vault = LocalEncryptedVault(store.state_dir / "vault")
        data = Path(args.source).read_bytes()
        rid = vault.put_record(kind=args.kind, data=data)
        print(json.dumps({"record_id": rid, "kind": args.kind, "encrypted_at_rest": True}, indent=2))
        return 0
    return 1


def _cmd_swarm_mesh(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    coord = SwarmCoordinator(store.state_dir / "swarms.json")
    kem_path = store.state_dir / "kem_keypair.json"
    if args.sm_cmd == "list":
        print(json.dumps({"swarms": coord.list_swarms(), "e2ee_protected": True}, indent=2))
        return 0
    if args.sm_cmd == "create":
        kp = HybridKemKeyPair.load(kem_path) if kem_path.is_file() else HybridKemKeyPair.generate()
        if not kem_path.is_file():
            kp.save(kem_path)
        summary = coord.form_swarm(
            name=args.name,
            kind=SwarmKind(args.kind),
            founder_id=args.founder_id,
            founder_kem_keypair=kp,
            topic_or_model_root=args.topic,
        )
        print(json.dumps(summary, indent=2))
        return 0
    return 1


def _cmd_catalog(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    trust = ModelTrustRegistry(store.state_dir / "model_trust.json")
    if args.cat_cmd == "show":
        print(json.dumps(auto_group_manifests(store.list_manifests(), trust), indent=2))
        return 0
    if args.cat_cmd == "pin":
        rec = trust.pin_standardized_verified(args.merkle_root, base_model_merkle_root=args.base_root)
        print(json.dumps(rec.to_dict(), indent=2))
        return 0
    if args.cat_cmd == "slash":
        rec = trust.slash_model(args.merkle_root, reason=args.reason)
        print(json.dumps(rec.to_dict(), indent=2))
        return 0
    return 1


def _cmd_schedule(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    sched_path = store.state_dir / "schedule.json"
    cur = OperatorSchedulePolicy.load(sched_path)

    if args.sched_cmd == "show":
        print(json.dumps(cur.to_dict(), indent=2))
        return 0
    if args.sched_cmd == "pause":
        updated = OperatorSchedulePolicy(**{**cur.to_dict(), "paused": True})
        updated.save(sched_path)
        print(json.dumps(updated.to_dict(), indent=2))
        return 0
    if args.sched_cmd == "resume":
        updated = OperatorSchedulePolicy(**{**cur.to_dict(), "paused": False})
        updated.save(sched_path)
        print(json.dumps(updated.to_dict(), indent=2))
        return 0
    if args.sched_cmd == "set":
        d = cur.to_dict()
        if args.seeding is not None:
            d["allow_seeding"] = args.seeding == "on"
        if args.inference is not None:
            d["allow_inference"] = args.inference == "on"
        if args.train is not None:
            d["allow_lora_train"] = args.train == "on"
        if args.ci is not None:
            d["allow_ci_verify"] = args.ci == "on"
        if args.hours:
            if args.hours.lower() == "any":
                d["active_start_hour_utc"] = None
                d["active_end_hour_utc"] = None
            else:
                s_h, e_h = args.hours.split("-", 1)
                d["active_start_hour_utc"] = int(s_h)
                d["active_end_hour_utc"] = int(e_h)
        if args.gpu_percent is not None:
            d["max_gpu_percent"] = args.gpu_percent
        if args.ac_only is not None:
            d["require_ac_power"] = args.ac_only == "on"
        if args.max_cpu_load is not None:
            d["max_cpu_load_ratio"] = args.max_cpu_load
        if args.max_upload_kbps is not None:
            d["max_upload_kbps"] = args.max_upload_kbps
        updated = OperatorSchedulePolicy.from_dict(d)
        updated.save(sched_path)
        print(json.dumps(updated.to_dict(), indent=2))
        return 0
    return 1


def _cmd_ci(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    if args.ci_cmd == "run":
        runner = UltrafastCIRunner(repo_root=Path(args.repo), cache_dir=store.state_dir / "ci_cas")
        verifier_key = (
            _load_or_create_keypair(store.state_dir / "ci_verifier_key.json", sig_alg=args.sig_alg)
            if args.sign
            else None
        )
        report = runner.run(
            amorphous_iterations=args.iterations,
            include_python_tests=not args.no_python,
            include_rust_tests=not args.no_rust,
            verifier_id=args.verifier_id if args.sign else "",
            verifier_key=verifier_key,
            baseline_tests_count=args.baseline_tests,
        )
        print(json.dumps(report.to_dict(), indent=2))
        return 0 if report.passed else 1
    if args.ci_cmd == "worker":
        policy = load_policies([DEFAULT_POLICY_NAME])
        ci_key = _load_or_create_keypair(store.state_dir / "ci_verifier_key.json", sig_alg=args.sig_alg)
        kem_path = store.state_dir / "kem_keypair.json"
        kem_kp = HybridKemKeyPair.load(kem_path) if kem_path.is_file() else HybridKemKeyPair.generate()
        if not kem_path.is_file():
            kem_kp.save(kem_path)
        verifier = PrivateCIVerifier(
            verifier_id=args.verifier_id,
            signing_key=ci_key,
            kem_keypair=kem_kp,
            schedule_path=store.state_dir / "schedule.json",
        )
        node = SwarmNode(
            store=store,
            policy=policy,
            ci_verifier=verifier,
            host=args.host,
            port=args.port,
        )

        async def _run_worker() -> None:
            url = await node.start()
            print(
                json.dumps(
                    {
                        "status": "listening",
                        "url": url,
                        "verifier": verifier.public_info(),
                    },
                    indent=2,
                ),
                flush=True,
            )
            try:
                await asyncio.Future()
            except asyncio.CancelledError:
                pass
            finally:
                await node.stop()

        try:
            asyncio.run(_run_worker())
        except KeyboardInterrupt:
            pass
        return 0
    if args.ci_cmd == "mesh-verify":
        files = collect_repo_source_files(Path(args.repo))
        commit = build_commit(
            files=files,
            parent_hash=GENESIS_PARENT,
            author_id="local-submitter",
            message="decentralized private CI verification",
        )
        client = PrivateCIMeshClient(proxy_url=args.proxy)

        async def _fanout() -> list[dict[str, object]]:
            res = await asyncio.gather(
                *(
                    client.submit_encrypted_ci_job(
                        peer_url=u,
                        commit=commit,
                        files=files,
                        baseline_tests_count=args.baseline_tests,
                        amorphous_iterations=args.iterations,
                        run_python_tests=args.python_tests,
                        run_rust_tests=args.rust_tests,
                    )
                    for u in args.peer
                )
            )
            return [r.to_dict() for r in res]

        results = asyncio.run(_fanout())
        passed_count = sum(1 for r in results if r.get("passed"))
        print(
            json.dumps(
                {
                    "tree_root": commit.tree_root,
                    "commit_hash": commit.commit_hash,
                    "peers_queried": len(results),
                    "peers_passed": passed_count,
                    "e2ee_protected": True,
                    "results": results,
                },
                indent=2,
            )
        )
        return 0 if passed_count == len(results) and len(results) > 0 else 1
    return 1


def _cmd_pi(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policies(args.policy or [DEFAULT_POLICY_NAME])
    backend = (
        EchoTestBackend()
        if args.backend == "echo"
        else OpenAICompatibleBackend(base_url=args.upstream_url)
    )
    runtime = PiHarnessRuntime(
        store=store,
        local_backend=backend,
        policy=policy,
        system_prompt=args.system,
        proxy_url=args.proxy,
    )
    res = asyncio.run(
        runtime.run(
            model_ref=args.model,
            prompt=args.prompt,
            max_tokens=args.max_tokens,
            lora_ref=args.lora,
            remote_provider_url=args.provider,
        )
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0


def _cmd_gateway(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policies(args.policy or [DEFAULT_POLICY_NAME])
    backend = (
        EchoTestBackend()
        if args.backend == "echo"
        else OpenAICompatibleBackend(base_url=args.upstream_url)
    )
    gw = LocalOpenAIGateway(
        store=store,
        policy=policy,
        remote_provider_url=args.provider,
        local_backend=backend,
        encrypt_remote=not args.no_encrypt,
        proxy_url=args.proxy,
        host=args.host,
        port=args.port,
    )

    async def _run() -> None:
        url = await gw.start()
        print(
            json.dumps(
                {
                    "status": "listening",
                    "openai_base_url": f"{url}/v1",
                    "remote_provider_url": args.provider,
                    "e2ee_default": not args.no_encrypt,
                    "zero_pii_logging": True,
                },
                indent=2,
            ),
            flush=True,
        )
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            pass
        finally:
            await gw.stop()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_resolve(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    policy = load_policies(args.policy or [DEFAULT_POLICY_NAME])
    res = resolve_model(
        ref=args.ref,
        store=store,
        policy=policy,
        output_dir=Path(args.out) if args.out else None,
        allow_untrusted_custom=not args.strict_trust,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    server = HidingFaceMcpServer(store=store, repo_root=Path(args.repo))
    return server.serve_stdio()


def _cmd_hooks(args: argparse.Namespace) -> int:
    if args.hooks_cmd == "install":
        hook_path = install_git_hook(Path(args.repo), hook=args.hook, iterations=args.iterations)
        print(json.dumps({"installed": True, "hook": args.hook, "path": str(hook_path)}, indent=2))
        return 0
    return 1


def _cmd_gossip(args: argparse.Namespace) -> int:
    store = ModelStore(Path(args.data_dir) if args.data_dir else None)
    table = PeerGossipTable(store.state_dir / "gossip_peers.json")
    if args.gossip_cmd == "discover":
        peers = table.discover(service=args.service or None)
        print(json.dumps({"service_filter": args.service or "all", "peers": [p.to_dict() for p in peers]}, indent=2))
        return 0
    if args.gossip_cmd == "announce":
        kp = _load_or_create_keypair(store.state_dir / "gossip_node_key.json", sig_alg=args.sig_alg)
        kem_path = store.state_dir / "kem_keypair.json"
        kem_kp = HybridKemKeyPair.load(kem_path) if kem_path.is_file() else HybridKemKeyPair.generate()
        if not kem_path.is_file():
            kem_kp.save(kem_path)
        ann = sign_peer_announcement(
            endpoint_url=args.endpoint,
            services=tuple(args.service),
            keypair=kp,
            seq=args.seq,
            ttl_seconds=args.ttl,
            kem_public_key_b64=kem_kp.public_key_b64,
            kem_alg=kem_kp.kem_alg,
        )
        table.merge([ann])
        print(json.dumps(ann.to_dict(), indent=2))
        return 0
    if args.gossip_cmd == "sync":
        res = asyncio.run(
            gossip_sync_round(
                table=table,
                seed_urls=args.peer,
                max_hops=args.max_hops,
                proxy_url=args.proxy,
            )
        )
        print(json.dumps(res, indent=2))
        return 0
    return 1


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
        prog="hidf",
        description="Hiding Face (`hidf` / `hidingface`): privacy-preserving, crypto-agile, post-quantum-ready P2P model distribution and inference framework.",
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
    p_pub.add_argument("--policy", action="append", default=None, help="Policy rulepack name or JSON path (repeatable to compose).")
    p_pub.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE, help="Chunk size in bytes.")
    p_pub.add_argument("--hash-alg", default=DEFAULT_HASH_ALG, choices=list(supported_hash_algorithms()), help="Merkle hash algorithm (for example sha256, sha3_512, blake2b).")
    p_pub.add_argument("--sig-alg", default=DEFAULT_SIG_ALG, choices=list(supported_signature_algorithms()), help="Publisher signature algorithm (for example ed25519, ml-dsa-65, ed25519+ml-dsa-65).")
    p_pub.add_argument("--sign", action="store_true", help="Sign manifest with local publisher key.")
    p_pub.set_defaults(func=_cmd_publish)

    p_pull = sub.add_parser("pull", help="Pull and verify a model from P2P swarm peers.")
    p_pull.add_argument("ref", help="Model ID or 64-char SHA-256 Merkle root.")
    p_pull.add_argument("--peer", action="append", required=True, help="Seed peer URL (repeatable).")
    p_pull.add_argument("--attestation", default=None, help="Path to zero-PII ComplianceAttestationToken JSON.")
    p_pull.add_argument("--policy", action="append", default=None, help="Local policy rulepack name or path (repeatable to compose).")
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
    p_ins.add_argument("--policy", action="append", default=None, help="Policy rulepack name or path (repeatable to compose).")
    p_ins.set_defaults(func=_cmd_inspect)

    p_path = sub.add_parser("path", help="Print local assembled directory path for a model (for llama.cpp/Ollama).")
    p_path.add_argument("ref", help="Model ID or Merkle root.")
    p_path.set_defaults(func=_cmd_path)

    p_pol = sub.add_parser("policy", help="Inspect adaptive compliance policy rulepacks.")
    pol_sub = p_pol.add_subparsers(dest="policy_cmd", required=True)
    pol_sub.add_parser("list", help="List bundled policy rulepacks.")
    p_pol_show = pol_sub.add_parser("show", help="Print a policy rulepack as JSON.")
    p_pol_show.add_argument("name", nargs="?", default=DEFAULT_POLICY_NAME)
    p_pol_comp = pol_sub.add_parser("compose", help="Compose multiple policy rulepacks using strictest-wins lattice rules.")
    p_pol_comp.add_argument("names", nargs="+", help="Two or more policy names or JSON file paths.")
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
    p_mint.add_argument("--sig-alg", default=DEFAULT_SIG_ALG, choices=list(supported_signature_algorithms()), help="Token signature algorithm (ed25519, ml-dsa-65, ed25519+ml-dsa-65).")
    p_mint.add_argument("--commitment-hash-alg", default=DEFAULT_HASH_ALG, choices=list(supported_hash_algorithms()), help="Blinded commitment hash algorithm (sha256, sha3_512, etc.).")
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

    p_arev = att_sub.add_parser("revoke", help="Revoke a token ID, IAP issuer key, or model publisher key locally.")
    p_arev.add_argument("--token-id", default="", help="ComplianceAttestationToken token_id to revoke.")
    p_arev.add_argument("--issuer", default="", help="IAP issuer_id to revoke.")
    p_arev.add_argument("--key-id", default="*", help="IAP key_id to revoke (defaults to '*' for all keys of issuer).")
    p_arev.add_argument("--publisher", default="", help="Publisher public key (base64) or 16-char fingerprint to revoke.")
    p_att.set_defaults(func=_cmd_attest)

    p_rcpt = sub.add_parser("receipts", help="Verify and list the zero-PII hash-chained compliance receipt ledger.")
    p_rcpt.add_argument("--limit", type=int, default=50)
    p_rcpt.set_defaults(func=_cmd_receipts)

    p_srv = sub.add_parser("serve", help="Run a decentralized P2P weight swarm peer node.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=7744)
    p_srv.add_argument("--policy", action="append", default=None, help="Policy rulepack name or path (repeatable to compose).")
    p_srv.add_argument("--peer", action="append", default=[], help="Known peer URLs advertised over PEX.")
    p_srv.add_argument("--anti-leech", action="store_true", help="Throttle chronic zero-upload leechers after free bootstrap chunks.")
    p_srv.add_argument("--free-bootstrap-chunks", type=int, default=8, help="Free chunks served to new peers before requiring seeder credit.")
    p_srv.add_argument("--enable-ci-verifier", action="store_true", help="Also serve zero-retention E2EE decentralized CI verification (/v1/ci/verify).")
    p_srv.add_argument("--verifier-id", default="peer-ci-verifier", help="Verifier ID when --enable-ci-verifier is active.")
    p_srv.add_argument("--sig-alg", default=DEFAULT_SIG_ALG, choices=list(supported_signature_algorithms()), help="Signature algorithm for CI attestations.")
    p_srv.set_defaults(func=_cmd_serve)

    p_prov = sub.add_parser("provide", help="Provide P2P model inference to peers (free or paid with EVM crypto).")
    p_prov.add_argument("--host", default="127.0.0.1")
    p_prov.add_argument("--port", type=int, default=7755)
    p_prov.add_argument("--policy", action="append", default=None, help="Policy rulepack name or path (repeatable to compose).")
    p_prov.add_argument("--sig-alg", default=DEFAULT_SIG_ALG, choices=list(supported_signature_algorithms()), help="Invoice signature algorithm (ed25519, ml-dsa-65, ed25519+ml-dsa-65).")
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
    p_prov.add_argument("--require-e2ee", action="store_true", help="Reject unencrypted inference requests; require X25519+ML-KEM-768 E2EE.")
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
    p_inf.add_argument("--encrypt", action="store_true", help="Encrypt prompt, messages, files, and response end-to-end with Hybrid X25519+ML-KEM-768.")
    p_inf.add_argument("--proxy", default=None, help="Optional SOCKS5h/Tor proxy URL.")
    p_inf.set_defaults(func=_cmd_infer)

    p_ui = sub.add_parser("ui", help="Start the local Hiding Face web console (127.0.0.1 only).")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8768)
    p_ui.add_argument("--policy", default=DEFAULT_POLICY_NAME)
    p_ui.set_defaults(func=_cmd_ui)

    p_tp = sub.add_parser("train-publish", help="Scan, bind training provenance, sign, and publish a freshly trained checkpoint.")
    p_tp.add_argument("checkpoint", help="Path to safe checkpoint file (.safetensors/.gguf/.onnx) or directory.")
    p_tp.add_argument("--id", required=True, help="Model ID (for example local/my-finetune-8b).")
    p_tp.add_argument("--origin", required=True, help="ISO-2 origin country code.")
    p_tp.add_argument("--params", type=float, required=True, help="Parameter count in billions.")
    p_tp.add_argument("--flops", type=float, default=None, help="Optional training compute exponent (log10 FLOPs).")
    p_tp.add_argument("--license", default="Apache-2.0")
    p_tp.add_argument("--version", default="1.0.0")
    p_tp.add_argument("--category", action="append", default=[])
    p_tp.add_argument("--description", default="")
    p_tp.add_argument("--base-root", default="", help="Merkle root of the base model (64 or 128 hex chars).")
    p_tp.add_argument("--steps", type=int, default=0, help="Number of training steps.")
    p_tp.add_argument("--dataset-digest", default="", help="SHA-256 or SHA3-512 digest of training dataset manifest.")
    p_tp.add_argument("--framework", default="pytorch", help="Training framework name (pytorch, mlx, llama.cpp, etc.).")
    p_tp.add_argument("--seed", type=int, default=None, help="Optional reproducible training seed.")
    p_tp.add_argument("--policy", action="append", default=None)
    p_tp.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE)
    p_tp.add_argument("--hash-alg", default=DEFAULT_HASH_ALG, choices=list(supported_hash_algorithms()))
    p_tp.add_argument("--sig-alg", default=DEFAULT_SIG_ALG, choices=list(supported_signature_algorithms()))
    p_tp.add_argument("--sign", action="store_true")
    p_tp.set_defaults(func=_cmd_train_publish)

    p_scan = sub.add_parser("scan", help="Run deep malware, polyglot, SSTI, and container structure scan on artifacts.")
    p_scan.add_argument("target", help="File or directory to scan.")
    p_scan.set_defaults(func=_cmd_scan)

    p_mask = sub.add_parser("mask", help="Manage untraceable pseudonymous seeder masks and rotate via change-mask.")
    mask_sub = p_mask.add_subparsers(dest="mask_cmd", required=True)
    p_minit = mask_sub.add_parser("init", help="Create a new pseudonymous seeder mask (0600 local key).")
    p_minit.add_argument("--pseudonym", required=True)
    p_minit.add_argument("--sig-alg", default=DEFAULT_SIG_ALG, choices=list(supported_signature_algorithms()))
    mask_sub.add_parser("show", help="Show active seeder pseudonym, mask ID, and trust score.")
    p_mchg = mask_sub.add_parser("change", help="Rotate to a fresh untraceable pseudonym, wipe history, keep quantized trust score.")
    p_mchg.add_argument("--pseudonym", required=True, help="Brand-new pseudonym.")
    p_mchg.add_argument("--sig-alg", default=None, choices=list(supported_signature_algorithms()))
    p_mchg.add_argument("--delay-seconds", type=int, default=0, help="Optional anti-timing-correlation activation delay.")
    p_mask.set_defaults(func=_cmd_mask)

    p_lb = sub.add_parser("leaderboard", help="Show the zero-PII pseudonymous seeder trust leaderboard.")
    p_lb.add_argument("--limit", type=int, default=25)
    p_lb.set_defaults(func=_cmd_leaderboard)

    p_aud = sub.add_parser("security-audit", help="Run the amorphous polymorphic adversarial security fuzzing gate.")
    p_aud.add_argument("--iterations", type=int, default=20, help="Number of randomized mutation cycles.")
    p_aud.add_argument("--seed", default="", help="Optional hex seed for deterministic reproduction.")
    p_aud.set_defaults(func=_cmd_security_audit)

    p_vcs = sub.add_parser("vcs", help="Inspect or P2P-sync the built-in decentralized Git-like VCS (zero GitHub).")
    vcs_sub = p_vcs.add_subparsers(dest="vcs_cmd", required=True)
    vcs_sub.add_parser("status", help="Show decentralized VCS head, commit count, and quorum governance.")
    p_vsync = vcs_sub.add_parser("sync", help="Clone or sync commits & blobs directly from P2P peers (with full local quorum + malware verification).")
    p_vsync.add_argument("--peer", action="append", required=True, help="Seed peer URL (repeatable; supports .onion via --proxy).")
    p_vsync.add_argument("--proxy", default=None, help="Optional SOCKS5h/Tor proxy URL (e.g. socks5h://127.0.0.1:9050).")
    p_vcs.set_defaults(func=_cmd_vcs)

    p_cmp = sub.add_parser("compute", help="Offer a bounded compute slice or inspect decentralized LoRA/inference jobs.")
    cmp_sub = p_cmp.add_subparsers(dest="compute_cmd", required=True)
    p_coff = cmp_sub.add_parser("offer", help="Publish a signed bounded GPU/CPU compute slice offer.")
    p_coff.add_argument("--endpoint", required=True, help="Provider node URL (http/https or .onion).")
    p_coff.add_argument("--accelerator", default="Local-GPU")
    p_coff.add_argument("--vram-gb", type=float, default=16.0)
    p_coff.add_argument("--gpu-percent", type=int, default=50, help="Bounded percentage of local GPU to share (1..100).")
    p_coff.add_argument("--role", action="append", default=["inference", "lora_train", "ci_verify"])
    p_coff.add_argument("--payout-address", required=True, help="Provider EVM address (0x...).")
    p_coff.add_argument("--asset", default="USDC", choices=["ETH", "USDC"])
    p_coff.add_argument("--chain-id", type=int, default=8453)
    p_coff.add_argument("--price-per-min", type=int, default=0)
    p_coff.add_argument("--sig-alg", default=DEFAULT_SIG_ALG, choices=list(supported_signature_algorithms()))
    cmp_sub.add_parser("list", help="List registered compute slice offers and jobs.")
    p_cmp.set_defaults(func=_cmd_compute)

    p_arsi = sub.add_parser("arsi", help="Manage the decentralized P-vs-NP ARSI self-improvement task board.")
    arsi_sub = p_arsi.add_subparsers(dest="arsi_cmd", required=True)
    arsi_sub.add_parser("tasks", help="List ARSI vulnerability, optimization, and hardening tasks.")
    arsi_sub.add_parser("courage", help="Show the official multi-size polyglot Courage ARSI model family blueprint.")
    arsi_sub.add_parser("objections", help="List formal append-only safety objections with preserved dissent.")
    arsi_sub.add_parser("ledger", help="Verify and list the append-only hash-chained ARSI experiment ledger (including negative results).")
    p_apost = arsi_sub.add_parser("post-task", help="Post a new machine-verifiable ARSI task.")
    p_apost.add_argument("--kind", required=True, choices=[k.value for k in ArsiTaskKind])
    p_apost.add_argument("--title", required=True)
    p_apost.add_argument("--description", default="")
    p_apost.add_argument("--target-commit", required=True)
    p_apost.add_argument("--min-speedup", type=float, default=1.0)
    p_apost.add_argument("--min-amorphous", type=int, default=10)
    p_apost.add_argument("--bounty", type=int, default=0)
    p_arsi.set_defaults(func=_cmd_arsi)

    p_e2 = sub.add_parser("e2ee", help="Hybrid post-quantum (X25519+ML-KEM-768 + AES-256-GCM) encryption for files, traces, and vault.")
    e2_sub = p_e2.add_subparsers(dest="e2ee_cmd", required=True)
    p_ek = e2_sub.add_parser("keygen", help="Generate and save local Hybrid PQ KEM keypair (0600).")
    p_ek.add_argument("--kem-alg", default="")
    p_ef = e2_sub.add_parser("encrypt-file", help="Encrypt a data file or training dataset for a peer.")
    p_ef.add_argument("source")
    p_ef.add_argument("--out", required=True)
    p_ef.add_argument("--recipient-pubkey", required=True)
    p_ef.add_argument("--kem-alg", default="x25519+ml-kem-768")
    p_ef.add_argument("--purpose", default="file_upload")
    p_df = e2_sub.add_parser("decrypt-file", help="Decrypt a peer-encrypted file or dataset using local KEM key.")
    p_df.add_argument("envelope")
    p_df.add_argument("--out-dir", required=True)
    p_df.add_argument("--purpose", default="file_upload")
    p_vp = e2_sub.add_parser("vault-put", help="Store a file, reasoning trace, or training data encrypted at rest in the local vault.")
    p_vp.add_argument("source")
    p_vp.add_argument("--kind", default="uploaded_file")
    p_e2.set_defaults(func=_cmd_e2ee)

    p_sm = sub.add_parser("swarm-mesh", help="Form and coordinate autonomous E2EE seed, inference, and agent swarms.")
    sm_sub = p_sm.add_subparsers(dest="sm_cmd", required=True)
    sm_sub.add_parser("list", help="List locally tracked encrypted swarms.")
    p_sc = sm_sub.add_parser("create", help="Form a new E2EE swarm with a Hybrid PQ wrapped 256-bit group key.")
    p_sc.add_argument("--name", required=True)
    p_sc.add_argument("--kind", default="agent_swarm", choices=[k.value for k in SwarmKind])
    p_sc.add_argument("--founder-id", default="local-founder")
    p_sc.add_argument("--topic", default="")
    p_sm.set_defaults(func=_cmd_swarm_mesh)

    p_cat = sub.add_parser("catalog", help="Inspect auto-grouped model/quant families and trust sections (verified vs custom untrusted).")
    cat_sub = p_cat.add_subparsers(dest="cat_cmd", required=True)
    cat_sub.add_parser("show", help="Print auto-grouped model/quant families sectioned by trust tier.")
    p_cpin = cat_sub.add_parser("pin", help="Pin a verified standardized model or quant Merkle root locally.")
    p_cpin.add_argument("merkle_root")
    p_cpin.add_argument("--base-root", default="")
    p_cslash = cat_sub.add_parser("slash", help="Quarantine and slash a compromised model Merkle root.")
    p_cslash.add_argument("merkle_root")
    p_cslash.add_argument("--reason", default="Slashed by security audit.")
    p_cat.set_defaults(func=_cmd_catalog)

    p_sch = sub.add_parser("schedule", help="Pause, resume, or schedule opportunistic seeding, inference, training, and CI on this device.")
    sch_sub = p_sch.add_subparsers(dest="sched_cmd", required=True)
    sch_sub.add_parser("show", help="Show current opportunistic device schedule.")
    sch_sub.add_parser("pause", help="Immediately pause seeding, inference, and training on this device.")
    sch_sub.add_parser("resume", help="Resume scheduled participation on this device.")
    p_sset = sch_sub.add_parser("set", help="Configure roles, active UTC hours, AC-power guard, and GPU/CPU caps.")
    p_sset.add_argument("--seeding", choices=["on", "off"], default=None)
    p_sset.add_argument("--inference", choices=["on", "off"], default=None)
    p_sset.add_argument("--train", choices=["on", "off"], default=None)
    p_sset.add_argument("--ci", choices=["on", "off"], default=None)
    p_sset.add_argument("--hours", default="", help="Active UTC hour range like '22-7' or 'any'.")
    p_sset.add_argument("--gpu-percent", type=int, default=None)
    p_sset.add_argument("--ac-only", choices=["on", "off"], default=None)
    p_sset.add_argument("--max-cpu-load", type=float, default=None)
    p_sset.add_argument("--max-upload-kbps", type=int, default=None)
    p_sch.set_defaults(func=_cmd_schedule)

    p_ci = sub.add_parser("ci", help="Run Hiding Face's own ultrafast content-addressed decentralized CI DAG.")
    ci_sub = p_ci.add_subparsers(dest="ci_cmd", required=True)
    p_cirun = ci_sub.add_parser("run", help="Run fail-fast malware gate + parallel cached tests + fresh amorphous fuzzing.")
    p_cirun.add_argument("--repo", default=".", help="Repository directory to verify.")
    p_cirun.add_argument("--iterations", type=int, default=12, help="Fresh amorphous mutation iterations.")
    p_cirun.add_argument("--no-python", action="store_true", help="Skip Python pytest stage.")
    p_cirun.add_argument("--no-rust", action="store_true", help="Skip Rust cargo test stage.")
    p_cirun.add_argument("--baseline-tests", type=int, default=0, help="Minimum required passing test count (zero regressions).")
    p_cirun.add_argument("--sign", action="store_true", help="Emit a signed decentralized CIAttestation on pass.")
    p_cirun.add_argument("--verifier-id", default="local-ci-verifier")
    p_cirun.add_argument("--sig-alg", default=DEFAULT_SIG_ALG, choices=list(supported_signature_algorithms()))
    p_ciwrk = ci_sub.add_parser("worker", help="Run a private zero-retention Hybrid PQ E2EE decentralized CI verifier peer.")
    p_ciwrk.add_argument("--host", default="127.0.0.1")
    p_ciwrk.add_argument("--port", type=int, default=7766)
    p_ciwrk.add_argument("--verifier-id", default="private-ci-worker")
    p_ciwrk.add_argument("--sig-alg", default=DEFAULT_SIG_ALG, choices=list(supported_signature_algorithms()))
    p_cimv = ci_sub.add_parser("mesh-verify", help="Fan out E2EE CI verification in parallel to independent P2P verifier peers.")
    p_cimv.add_argument("--repo", default=".", help="Repository directory to verify privately across peers.")
    p_cimv.add_argument("--peer", action="append", required=True, help="Remote CI verifier peer URL (repeatable).")
    p_cimv.add_argument("--proxy", default=None, help="Optional SOCKS5h/Tor proxy URL.")
    p_cimv.add_argument("--iterations", type=int, default=6)
    p_cimv.add_argument("--baseline-tests", type=int, default=0)
    p_cimv.add_argument("--python-tests", action="store_true")
    p_cimv.add_argument("--rust-tests", action="store_true")
    p_ci.set_defaults(func=_cmd_ci)

    p_pi = sub.add_parser("pi", help="Run verified local models and LoRA adapters directly inside the Pi-style harness.")
    pi_sub = p_pi.add_subparsers(dest="pi_cmd", required=True)
    p_pirun = pi_sub.add_parser("run", help="Execute a prompt against a verified local model/LoRA or remote P2P peer.")
    p_pirun.add_argument("model", help="Model ID or Merkle root.")
    p_pirun.add_argument("--prompt", required=True)
    p_pirun.add_argument("--system", default="")
    p_pirun.add_argument("--lora", default=None, help="Optional verified LoRA adapter model ID or Merkle root.")
    p_pirun.add_argument("--max-tokens", type=int, default=256)
    p_pirun.add_argument("--backend", default="echo", choices=["echo", "openai"])
    p_pirun.add_argument("--upstream-url", default="http://127.0.0.1:8080")
    p_pirun.add_argument("--provider", default=None, help="Optional remote P2P InferenceNode URL.")
    p_pirun.add_argument("--proxy", default=None)
    p_pirun.add_argument("--policy", action="append", default=None)
    p_pi.set_defaults(func=_cmd_pi)

    p_gw = sub.add_parser("gateway", help="Start a drop-in OpenAI-compatible local privacy gateway (OPENAI_BASE_URL=http://127.0.0.1:8787/v1).")
    p_gw.add_argument("--host", default="127.0.0.1")
    p_gw.add_argument("--port", type=int, default=8787)
    p_gw.add_argument("--provider", default=None, help="Optional remote P2P InferenceNode URL (encrypted with Hybrid PQ E2EE by default).")
    p_gw.add_argument("--no-encrypt", action="store_true", help="Disable Hybrid PQ E2EE when calling a remote provider.")
    p_gw.add_argument("--backend", default="echo", choices=["echo", "openai"])
    p_gw.add_argument("--upstream-url", default="http://127.0.0.1:8080")
    p_gw.add_argument("--proxy", default=None, help="Optional SOCKS5h/Tor proxy URL.")
    p_gw.add_argument("--policy", action="append", default=None)
    p_gw.set_defaults(func=_cmd_gateway)

    p_res = sub.add_parser("resolve", help="Verify and assemble a local model path (drop-in replacement for snapshot_download).")
    p_res.add_argument("ref", help="Model ID or Merkle root.")
    p_res.add_argument("--out", default=None, help="Output directory for verified assembled model.")
    p_res.add_argument("--strict-trust", action="store_true", help="Refuse untrusted custom models unless pinned or quorum-verified.")
    p_res.add_argument("--policy", action="append", default=None)
    p_res.set_defaults(func=_cmd_resolve)

    p_mcp = sub.add_parser("mcp", help="Run Hiding Face's zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server.")
    p_mcp.add_argument("--repo", default=".", help="Repository path for MCP CI tool calls.")
    p_mcp.set_defaults(func=_cmd_mcp)

    p_hk = sub.add_parser("hooks", help="Install local Git hooks running Hiding Face's ultrafast decentralized CI gate.")
    hk_sub = p_hk.add_subparsers(dest="hooks_cmd", required=True)
    p_hki = hk_sub.add_parser("install", help="Install a pre-push or pre-commit hook.")
    p_hki.add_argument("--hook", default="pre-push", choices=["pre-push", "pre-commit"])
    p_hki.add_argument("--repo", default=".")
    p_hki.add_argument("--iterations", type=int, default=8)
    p_hk.set_defaults(func=_cmd_hooks)

    p_gsp = sub.add_parser("gossip", help="Decentralized signed peer & service discovery mesh (zero central directory).")
    gsp_sub = p_gsp.add_subparsers(dest="gossip_cmd", required=True)
    p_gd = gsp_sub.add_parser("discover", help="List live cryptographically verified peers (optionally filtered by service role).")
    p_gd.add_argument("--service", default="", choices=["", "models", "ci_verify", "vcs", "swarm_relay", "inference"])
    p_ga = gsp_sub.add_parser("announce", help="Sign and publish a local peer capability announcement.")
    p_ga.add_argument("--endpoint", required=True)
    p_ga.add_argument("--service", action="append", default=["models", "vcs", "swarm_relay"])
    p_ga.add_argument("--seq", type=int, default=1)
    p_ga.add_argument("--ttl", type=int, default=3600)
    p_ga.add_argument("--sig-alg", default=DEFAULT_SIG_ALG, choices=list(supported_signature_algorithms()))
    p_gs = gsp_sub.add_parser("sync", help="Run multi-hop P2P gossip sync from 1+ bootstrap peers (supports Tor SOCKS5h).")
    p_gs.add_argument("--peer", action="append", required=True)
    p_gs.add_argument("--max-hops", type=int, default=2)
    p_gs.add_argument("--proxy", default=None)
    p_gsp.set_defaults(func=_cmd_gossip)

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
