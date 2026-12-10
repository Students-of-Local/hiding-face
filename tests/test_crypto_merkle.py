"""Tests for Ed25519 signing, binary Merkle trees, and unlinkable commitments."""

from __future__ import annotations

from hidingface.crypto import (
    KeyPair,
    compute_merkle_root,
    create_blinded_commitment,
    generate_merkle_proof,
    sha256_hex,
    sign_payload,
    verify_merkle_proof,
    verify_payload,
)


def test_ed25519_sign_verify_and_tamper_detection() -> None:
    kp = KeyPair.generate()
    payload = {"model_id": "local/demo", "merkle_root": "a" * 64}
    sig = sign_payload(payload, kp.private_key_b64)

    assert verify_payload(payload, sig, kp.public_key_b64) is True
    assert verify_payload({"model_id": "local/demo", "merkle_root": "b" * 64}, sig, kp.public_key_b64) is False

    other = KeyPair.generate()
    assert verify_payload(payload, sig, other.public_key_b64) is False


def test_merkle_tree_proofs_for_even_and_odd_leaf_counts() -> None:
    for count in (1, 2, 3, 5, 8):
        leaves = [sha256_hex(f"chunk-{i}".encode()) for i in range(count)]
        root = compute_merkle_root(leaves)
        assert len(root) == 64

        for idx, leaf in enumerate(leaves):
            proof = generate_merkle_proof(leaves, idx)
            assert verify_merkle_proof(leaf, proof, root) is True
            tampered_leaf = sha256_hex(f"tampered-{idx}".encode())
            assert verify_merkle_proof(tampered_leaf, proof, root) is False


def test_blinded_commitments_are_unlinkable_across_calls() -> None:
    c1, s1 = create_blinded_commitment("verified-user-42")
    c2, s2 = create_blinded_commitment("verified-user-42")

    assert c1 != c2
    assert s1 != s2
    assert "verified-user-42" not in c1
    assert len(c1) == 64 and len(c2) == 64
