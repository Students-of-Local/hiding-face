"""Audited cryptographic primitives for Hiding Face.

Uses `cryptography` (OpenSSL/Rust-backed Ed25519) and stdlib SHA-256.
Zero bespoke ciphers or custom hash constructions.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON encoding for signing and hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_merkle_root(leaf_hashes: list[str]) -> str:
    """Compute a domain-separated SHA-256 binary Merkle root over hex leaf hashes."""
    if not leaf_hashes:
        return sha256_hex(b"hidingface:merkle:empty")
    level = [sha256_hex(b"\x00" + bytes.fromhex(h)) for h in leaf_hashes]
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = bytes.fromhex(level[idx])
            right = bytes.fromhex(level[idx + 1] if idx + 1 < len(level) else level[idx])
            next_level.append(sha256_hex(b"\x01" + left + right))
        level = next_level
    return level[0]


def generate_merkle_proof(leaf_hashes: list[str], index: int) -> list[tuple[str, str]]:
    """Return sibling proof steps as (side, sibling_hex) for leaf at `index`."""
    if index < 0 or index >= len(leaf_hashes):
        raise IndexError(f"Leaf index {index} out of range for {len(leaf_hashes)} leaves.")
    level = [sha256_hex(b"\x00" + bytes.fromhex(h)) for h in leaf_hashes]
    proof: list[tuple[str, str]] = []
    pos = index
    while len(level) > 1:
        if pos % 2 == 0:
            sibling = level[pos + 1] if pos + 1 < len(level) else level[pos]
            proof.append(("right", sibling))
        else:
            proof.append(("left", level[pos - 1]))
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = bytes.fromhex(level[idx])
            right = bytes.fromhex(level[idx + 1] if idx + 1 < len(level) else level[idx])
            next_level.append(sha256_hex(b"\x01" + left + right))
        level = next_level
        pos //= 2
    return proof


def verify_merkle_proof(leaf_hash: str, proof: list[tuple[str, str]], expected_root: str) -> bool:
    cur = sha256_hex(b"\x00" + bytes.fromhex(leaf_hash))
    for side, sibling in proof:
        if side == "left":
            cur = sha256_hex(b"\x01" + bytes.fromhex(sibling) + bytes.fromhex(cur))
        elif side == "right":
            cur = sha256_hex(b"\x01" + bytes.fromhex(cur) + bytes.fromhex(sibling))
        else:
            return False
    return cur == expected_root.lower()


def create_blinded_commitment(subject_secret: str, nonce: bytes | None = None) -> tuple[str, str]:
    """Create an unlinkable salted commitment to a verified subject handle.

    Returns (commitment_hex, salt_hex). Two calls for the same subject with
    fresh random salts produce completely unlinkable commitments so peers and
    model hubs cannot correlate downloads to one individual.
    """
    salt = nonce if nonce is not None else secrets.token_bytes(32)
    digest = hashlib.sha256(b"hidingface:subject:v1:" + salt + b":" + subject_secret.encode("utf-8")).hexdigest()
    return digest, salt.hex()


@dataclass(frozen=True)
class KeyPair:
    private_key_b64: str
    public_key_b64: str

    @property
    def fingerprint(self) -> str:
        return sha256_hex(base64.b64decode(self.public_key_b64))[:16]

    @classmethod
    def generate(cls) -> KeyPair:
        priv = Ed25519PrivateKey.generate()
        priv_raw = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_raw = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return cls(
            private_key_b64=base64.b64encode(priv_raw).decode("ascii"),
            public_key_b64=base64.b64encode(pub_raw).decode("ascii"),
        )


def sign_payload(payload: dict[str, Any], private_key_b64: str) -> str:
    raw_priv = base64.b64decode(private_key_b64)
    priv = Ed25519PrivateKey.from_private_bytes(raw_priv)
    sig = priv.sign(canonical_json_bytes(payload))
    return base64.b64encode(sig).decode("ascii")


def verify_payload(payload: dict[str, Any], signature_b64: str, public_key_b64: str) -> bool:
    if not signature_b64 or not public_key_b64:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        sig = base64.b64decode(signature_b64)
        pub.verify(sig, canonical_json_bytes(payload))
        return True
    except (InvalidSignature, ValueError):
        return False
