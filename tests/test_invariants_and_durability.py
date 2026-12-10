"""Property-based, durability, concurrency, and RFC 9112 framing invariant tests."""

from __future__ import annotations

import asyncio
import concurrent.futures
import random
from pathlib import Path

import pytest

from hidingface._io import atomic_write_bytes, decode_chunked_body
from hidingface.attestation import ReceiptLedger
from hidingface.crypto import compute_merkle_root, generate_merkle_proof, sha256_hex, verify_merkle_proof
from hidingface.payments import PaymentError, SpentPaymentStore
from hidingface.policy import evaluate_metadata, load_policy
from hidingface.store import ModelStore
from hidingface.swarm import SwarmNode, _http_get
from hidingface.types import ComplianceTier, ModelMetadata, TransferAction


def test_property_merkle_invariants_across_1_to_33_leaves() -> None:
    rng = random.Random(20261210)
    for count in range(1, 34):
        leaves = [sha256_hex(rng.randbytes(32)) for _ in range(count)]
        root = compute_merkle_root(leaves)
        # Deterministic: recomputing yields identical root
        assert compute_merkle_root(list(leaves)) == root
        # Sample proof indices including first, middle, last
        for idx in {0, count // 2, count - 1}:
            proof = generate_merkle_proof(leaves, idx)
            assert verify_merkle_proof(leaves[idx], proof, root) is True
            # Flipping any single leaf invalidates the proof against the original root
            altered = sha256_hex(bytes.fromhex(leaves[idx]) + b"x")
            assert verify_merkle_proof(altered, proof, root) is False


def test_property_policy_monotonicity_never_downgrades_covered_to_open() -> None:
    policy = load_policy("trace-act-hr11301")
    rng = random.Random(9911)
    for _ in range(100):
        base_params = round(rng.uniform(0.5, 200.0), 2)
        higher_params = round(base_params + rng.uniform(0.1, 150.0), 2)
        origin = rng.choice(["US", "DE", "FR", "CN", "IR", "JP"])
        d_low = evaluate_metadata(
            ModelMetadata(model_id="local/m", version="1.0", license="MIT", origin_country=origin, parameters_billions=base_params),
            policy,
        )
        d_high = evaluate_metadata(
            ModelMetadata(model_id="local/m", version="1.0", license="MIT", origin_country=origin, parameters_billions=higher_params),
            policy,
        )
        if d_low.tier == ComplianceTier.COVERED:
            assert d_high.tier in (ComplianceTier.COVERED, ComplianceTier.BLOCKED)
            assert d_high.tier != ComplianceTier.OPEN


def test_concurrent_receipt_ledger_writes_preserve_intact_hash_chain(tmp_path: Path) -> None:
    ledger = ReceiptLedger(tmp_path / "receipts.jsonl")

    def _write_one(i: int) -> None:
        ledger.append(
            action=TransferAction.DOWNLOAD,
            model_id=f"local/model-{i}",
            merkle_root=sha256_hex(f"root-{i}".encode()),
            policy_id="trace-act-hr11301-2026-12",
            tier=ComplianceTier.COVERED,
            outcome="allowed_attested",
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_write_one, range(24)))

    ok, msg = ledger.verify_chain()
    assert ok is True, msg
    assert len(ledger.list_receipts()) == 24


def test_spent_payment_store_survives_restart_and_blocks_cross_instance_replay(tmp_path: Path) -> None:
    path = tmp_path / "spent.jsonl"
    s1 = SpentPaymentStore(path)
    s2 = SpentPaymentStore(path)

    s1.mark_spent("tx:8453:0x" + "ab" * 32, "inv_1")
    with pytest.raises(PaymentError, match="replay"):
        s2.mark_spent("tx:8453:0x" + "ab" * 32, "inv_2")

    s3 = SpentPaymentStore(path)
    assert s3.is_spent("tx:8453:0x" + "ab" * 32) is True


def test_rfc9112_chunked_decoder_valid_and_adversarial_frames() -> None:
    frame = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    assert decode_chunked_body(frame, max_bytes=1024) == b"hello world"

    # Cap enforced
    with pytest.raises(ValueError, match="cap"):
        decode_chunked_body(frame, max_bytes=8)

    # Truncated chunk rejected
    with pytest.raises(ValueError, match="Truncated"):
        decode_chunked_body(b"10\r\nshort\r\n", max_bytes=1024)

    # Non-hex size rejected
    with pytest.raises(ValueError, match="non-hex"):
        decode_chunked_body(b"ZZ\r\nabc\r\n0\r\n\r\n", max_bytes=1024)


def test_atomic_write_bytes_and_protocol_version_header(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "file.bin"
    atomic_write_bytes(target, b"v1")
    atomic_write_bytes(target, b"v2")
    assert target.read_bytes() == b"v2"

    async def _check_header() -> None:
        store = ModelStore(tmp_path / "node")
        node = SwarmNode(store=store, policy=load_policy("trace-act-hr11301"), host="127.0.0.1", port=0)
        url = await node.start()
        try:
            status, headers, _ = await _http_get(url, "/v1/health")
            assert status == 200
            assert headers.get("x-hidingface-protocol") == "1"
        finally:
            await node.stop()

    asyncio.run(_check_header())
