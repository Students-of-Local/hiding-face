"""Real end-to-end async multi-peer P2P swarm tests.

Verifies:
1. Anonymous P2P pull of open local models across multiple peers discovered via PEX.
2. Adversarial peer serving poisoned chunk bytes is detected, quarantined, and
   transparently recovered from an honest peer.
3. Wire-level TRACE Act enforcement: covered model chunk requests without a valid
   Ed25519 zero-PII ComplianceAttestationToken are rejected with HTTP 403, and
   succeed with a valid token while recording a zero-PII hash-chained receipt.
4. Resume behavior: cached chunks are not re-downloaded.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from hidingface.attestation import LocalEd25519IAP, ReceiptLedger, TrustedIssuerRegistry
from hidingface.crypto import KeyPair
from hidingface.policy import load_policy
from hidingface.store import ModelStore
from hidingface.swarm import ComplianceDeniedError, SwarmClient, SwarmNode
from hidingface.types import AssuranceLevel, ModelMetadata, TransferAction


def _make_sample_gguf(path: Path, size_bytes: int = 12_000) -> bytes:
    header = b"GGUF\x03\x00\x00\x00"
    payload = header + bytes((i * 31) % 251 for i in range(size_bytes - len(header)))
    path.write_bytes(payload)
    return payload


def test_p2p_open_model_pex_and_corrupt_peer_quarantine(tmp_path: Path) -> None:
    async def _run() -> None:
        policy = load_policy("trace-act-hr11301")
        src_file = tmp_path / "local-7b.gguf"
        expected_bytes = _make_sample_gguf(src_file, size_bytes=10_000)

        # Pack model into Peer A (honest) and Peer B (adversarial corruptor)
        pub_key = KeyPair.generate()
        store_a = ModelStore(tmp_path / "peer_a")
        store_b = ModelStore(tmp_path / "peer_b")
        meta = ModelMetadata(
            model_id="community/local-7b",
            version="1.0.0",
            license="Apache-2.0",
            origin_country="US",
            parameters_billions=7.0,
        )
        manifest = store_a.pack_model(src_file, meta, policy=policy, chunk_size=2048, signing_key=pub_key)
        store_b.pack_model(src_file, meta, policy=policy, chunk_size=2048, signing_key=pub_key)
        # Ensure manifest is identical on both peers
        store_b.save_manifest(manifest)

        # Corrupt chunk index 0 on Peer B (guaranteed first hit for seed_peers=[url_b])
        poisoned_sha = manifest.files[0].chunks[0].sha256

        node_a = SwarmNode(store=store_a, policy=policy, host="127.0.0.1", port=0)
        node_b = SwarmNode(store=store_b, policy=policy, host="127.0.0.1", port=0, corrupt_chunk_sha=poisoned_sha)

        url_a = await node_a.start()
        url_b = await node_b.start()
        # Wire Peer Exchange: client only knows Peer B initially, discovers Peer A via PEX
        node_b.add_peer(url_a)

        try:
            client_store = ModelStore(tmp_path / "client")
            client = SwarmClient(store=client_store, policy=policy, concurrency=3)
            report = await client.pull_model(ref=manifest.merkle_root, seed_peers=[url_b])

            assert report.model_id == "community/local-7b"
            assert report.total_chunks == len(manifest.files[0].chunks)
            assert report.downloaded_chunks == report.total_chunks
            assert report.cached_chunks == 0
            assert url_b in report.quarantined_peers
            assert url_a in report.peers_used

            assembled = report.output_dir / "local-7b.gguf"
            assert assembled.read_bytes() == expected_bytes

            # Second pull reuses verified cache (0 chunks downloaded)
            report2 = await client.pull_model(ref=manifest.merkle_root, seed_peers=[url_a])
            assert report2.downloaded_chunks == 0
            assert report2.cached_chunks == report.total_chunks
        finally:
            await node_a.stop()
            await node_b.stop()

    asyncio.run(_run())


def test_p2p_covered_model_enforces_zero_pii_attestation_on_wire(tmp_path: Path) -> None:
    async def _run() -> None:
        policy = load_policy("trace-act-hr11301")
        src_file = tmp_path / "frontier-120b.gguf"
        expected_bytes = _make_sample_gguf(src_file, size_bytes=6_000)

        iap = LocalEd25519IAP("us-regulated-iap", "k1", KeyPair.generate())
        registry = TrustedIssuerRegistry([iap.trusted_key])

        seed_store = ModelStore(tmp_path / "seed")
        meta = ModelMetadata(
            model_id="frontier/model-120b",
            version="1.0.0",
            license="Apache-2.0",
            origin_country="US",
            parameters_billions=120.0,
        )
        manifest = seed_store.pack_model(src_file, meta, policy=policy, chunk_size=2048, signing_key=KeyPair.generate())

        ledger = ReceiptLedger(seed_store.state_dir / "receipts.jsonl")
        node = SwarmNode(
            store=seed_store,
            policy=policy,
            trusted_issuers=registry,
            ledger=ledger,
            host="127.0.0.1",
            port=0,
        )
        url = await node.start()

        try:
            client_store = ModelStore(tmp_path / "leecher")
            client = SwarmClient(store=client_store, policy=policy)

            # 1. Missing attestation is blocked locally AND on the wire
            with pytest.raises(ComplianceDeniedError):
                await client.pull_model(ref=manifest.merkle_root, seed_peers=[url], attestation=None)

            # 2. Forged/untrusted attestation is rejected by the peer over the wire with 403
            rogue_iap = LocalEd25519IAP("rogue-iap", "k9", KeyPair.generate())
            forged_token = rogue_iap.issue_token("attacker-handle")
            with pytest.raises(ComplianceDeniedError, match="403"):
                await client.pull_model(ref=manifest.merkle_root, seed_peers=[url], attestation=forged_token)
            assert node.stats["compliance_denials"] >= 1

            # 3. Valid zero-PII Ed25519 attestation succeeds and writes intact hash-chained receipts
            valid_token = iap.issue_token(
                subject_secret="verified-developer-77",
                scopes=(TransferAction.DOWNLOAD,),
                assurance_level=AssuranceLevel.KYC_L1,
                jurisdiction_cleared=True,
                ttl_seconds=3600,
            )
            report = await client.pull_model(ref=manifest.merkle_root, seed_peers=[url], attestation=valid_token)
            assert (report.output_dir / "frontier-120b.gguf").read_bytes() == expected_bytes
            assert node.stats["attested_transfers"] == manifest.total_chunks

            ok_chain, _ = ledger.verify_chain()
            assert ok_chain is True
            raw_ledger = ledger.path.read_text(encoding="utf-8")
            assert "verified-developer-77" not in raw_ledger
        finally:
            await node.stop()

    asyncio.run(_run())
