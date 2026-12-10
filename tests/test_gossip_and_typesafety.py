"""Non-vacuous tests for Decentralized Signed Peer Gossip Mesh and PEP 561 Type Safety."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

import hidingface
from hidingface import (
    GossipError,
    HybridKemKeyPair,
    KeyPair,
    ModelStore,
    PeerGossipTable,
    SignedPeerAnnouncement,
    SwarmNode,
    gossip_sync_round,
    load_policy,
    post_quantum_native_available,
    sign_peer_announcement,
    verify_peer_announcement,
)


def test_signed_gossip_rejects_forgeries_replay_and_expired_records(tmp_path: Path) -> None:
    sig_alg = "ed25519+ml-dsa-65" if post_quantum_native_available() else "ed25519"
    kp = KeyPair.generate(sig_alg)
    kem = HybridKemKeyPair.generate()
    now = int(time.time())

    ann1 = sign_peer_announcement(
        endpoint_url="http://127.0.0.1:7744",
        services=("models", "ci_verify", "vcs"),
        keypair=kp,
        seq=2,
        ttl_seconds=3600,
        kem_public_key_b64=kem.public_key_b64,
        kem_alg=kem.kem_alg,
        now=now,
    )
    verify_peer_announcement(ann1, now=now)

    # 1. Tampered URL fails signature verification
    forged = SignedPeerAnnouncement(
        peer_id=ann1.peer_id,
        endpoint_url="http://127.0.0.1:9999",
        services=ann1.services,
        seq=ann1.seq,
        timestamp=ann1.timestamp,
        ttl_seconds=ann1.ttl_seconds,
        public_key_b64=ann1.public_key_b64,
        sig_alg=ann1.sig_alg,
        kem_public_key_b64=ann1.kem_public_key_b64,
        kem_alg=ann1.kem_alg,
        signature=ann1.signature,
    )
    with pytest.raises(GossipError):
        verify_peer_announcement(forged, now=now)

    # 2. Expired TTL fails closed
    with pytest.raises(GossipError):
        verify_peer_announcement(ann1, now=now + 4000)

    # 3. Monotonic seq rejects stale/replayed announcement (seq=1 <= seq=2)
    table = PeerGossipTable(tmp_path / "gossip.json")
    assert table.merge([ann1], now=now) == 1
    stale = sign_peer_announcement(
        endpoint_url="http://127.0.0.1:7744",
        services=("models",),
        keypair=kp,
        seq=1,
        ttl_seconds=3600,
        now=now,
    )
    assert table.merge([stale, forged], now=now) == 0

    # 4. Higher seq=3 atomically replaces seq=2
    newer = sign_peer_announcement(
        endpoint_url="http://127.0.0.1:7744",
        services=("models", "ci_verify", "vcs", "swarm_relay"),
        keypair=kp,
        seq=3,
        ttl_seconds=3600,
        now=now,
    )
    assert table.merge([newer], now=now) == 1
    live = table.discover(service="swarm_relay", now=now)
    assert len(live) == 1
    assert live[0].seq == 3


def test_live_multi_hop_decentralized_gossip_discovery(tmp_path: Path) -> None:
    sig_alg = "ed25519+ml-dsa-65" if post_quantum_native_available() else "ed25519"
    policy = load_policy("trace-act-hr11301")

    node_a = SwarmNode(store=ModelStore(tmp_path / "node_a"), policy=policy, port=0)
    node_b = SwarmNode(store=ModelStore(tmp_path / "node_b"), policy=policy, port=0)
    kp_a = KeyPair.generate(sig_alg)
    kp_b = KeyPair.generate(sig_alg)
    kp_c = KeyPair.generate(sig_alg)
    kem_a = HybridKemKeyPair.generate()

    async def _run() -> None:
        url_a = await node_a.start()
        url_b = await node_b.start()
        try:
            ann_a = sign_peer_announcement(
                endpoint_url=url_a,
                services=("ci_verify", "vcs", "swarm_relay"),
                keypair=kp_a,
                seq=1,
                kem_public_key_b64=kem_a.public_key_b64,
                kem_alg=kem_a.kem_alg,
            )
            ann_b = sign_peer_announcement(
                endpoint_url=url_b,
                services=("models", "vcs"),
                keypair=kp_b,
                seq=1,
            )
            # Node A knows itself; Node B knows itself AND Node A
            node_a.gossip_table.merge([ann_a])
            node_b.gossip_table.merge([ann_b, ann_a])

            # Fresh Node C knows ONLY Node B -> discovers Node A & its ci_verify + Hybrid PQ KEM key via gossip!
            table_c = PeerGossipTable(tmp_path / "node_c_gossip.json")
            ann_c = sign_peer_announcement(
                endpoint_url="http://127.0.0.1:7799",
                services=("inference",),
                keypair=kp_c,
                seq=1,
            )
            summary = await gossip_sync_round(
                table=table_c,
                seed_urls=[url_b],
                own_announcement=ann_c,
                max_hops=2,
            )
            assert summary["live_peers_known"] == 3
            assert url_a in summary["endpoints"]
            assert url_b in summary["endpoints"]

            # Node C filters discovered peers by service role
            ci_peers = table_c.discover(service="ci_verify")
            assert len(ci_peers) == 1
            assert ci_peers[0].endpoint_url == url_a
            assert ci_peers[0].kem_public_key_b64 == kem_a.public_key_b64

            # Node B also learned Node C's signed announcement during the gossip exchange
            b_inference_peers = node_b.gossip_table.discover(service="inference")
            assert len(b_inference_peers) == 1
            assert b_inference_peers[0].peer_id == kp_c.fingerprint
        finally:
            await node_a.stop()
            await node_b.stop()

    asyncio.run(_run())


def test_pep561_py_typed_marker_is_packaged() -> None:
    pkg_dir = Path(hidingface.__file__).resolve().parent
    assert (pkg_dir / "py.typed").is_file()
    assert hidingface.__version__ == "1.0.0"
