"""Audited cryptographic primitives with crypto-agility seams for Hiding Face.

Uses `cryptography` (OpenSSL/Rust-backed Ed25519) and stdlib SHA-256 by default,
while exposing explicit hash and signature algorithm registries so operators
can migrate to stronger hashes (SHA-3, BLAKE2b, SHA-512) or post-quantum
signature schemes (such as NIST ML-DSA / SLH-DSA) without breaking v1 seams.
Zero bespoke ciphers or custom hash constructions.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
from dataclasses import dataclass
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_MLDSA65PrivateKey: Any = None
_MLDSA65PublicKey: Any = None
try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PrivateKey as _mldsa_priv,
        MLDSA65PublicKey as _mldsa_pub,
    )
    _MLDSA65PrivateKey = _mldsa_priv
    _MLDSA65PublicKey = _mldsa_pub
    _HAS_MLDSA65 = True
except Exception:  # pragma: no cover - fallback on OpenSSL < 3.5
    _HAS_MLDSA65 = False

DEFAULT_HASH_ALG = "sha256"
DEFAULT_SIG_ALG = "ed25519"
PQ_SIG_ALG = "ml-dsa-65"
HYBRID_PQ_SIG_ALG = "ed25519+ml-dsa-65"

_ED25519_PRIV_LEN = 32
_ED25519_PUB_LEN = 32
_ED25519_SIG_LEN = 64

SignFn = Callable[[bytes, str], str]
VerifyFn = Callable[[bytes, str, str], bool]


def post_quantum_native_available() -> bool:
    """Return True when native NIST FIPS 204 ML-DSA-65 is backed by OpenSSL/cryptography."""
    return _HAS_MLDSA65


class UnsupportedAlgorithmError(ValueError):
    """Raised fail-closed when an unknown hash or signature algorithm is requested."""


def _make_blake2b_256() -> Any:
    return hashlib.blake2b(digest_size=32)


_HASH_FACTORIES: dict[str, Callable[[], Any]] = {
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
    "sha3_256": hashlib.sha3_256,
    "sha3_512": hashlib.sha3_512,
    "blake2b": _make_blake2b_256,
}


def supported_hash_algorithms() -> tuple[str, ...]:
    return tuple(sorted(_HASH_FACTORIES.keys()))


def new_hasher(hash_alg: str = DEFAULT_HASH_ALG) -> Any:
    alg = hash_alg.strip().lower()
    factory = _HASH_FACTORIES.get(alg)
    if factory is None:
        raise UnsupportedAlgorithmError(
            f"Unsupported hash algorithm '{hash_alg}'; supported: {list(supported_hash_algorithms())}."
        )
    return factory()


def hash_hex(data: bytes, hash_alg: str = DEFAULT_HASH_ALG) -> str:
    h = new_hasher(hash_alg)
    h.update(data)
    return str(h.hexdigest())


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON encoding for signing and hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_merkle_root(leaf_hashes: list[str], hash_alg: str = DEFAULT_HASH_ALG) -> str:
    """Compute a domain-separated binary Merkle root over hex leaf hashes."""
    if not leaf_hashes:
        return hash_hex(b"hidingface:merkle:empty", hash_alg=hash_alg)
    level = [hash_hex(b"\x00" + bytes.fromhex(h), hash_alg=hash_alg) for h in leaf_hashes]
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = bytes.fromhex(level[idx])
            right = bytes.fromhex(level[idx + 1] if idx + 1 < len(level) else level[idx])
            next_level.append(hash_hex(b"\x01" + left + right, hash_alg=hash_alg))
        level = next_level
    return level[0]


def generate_merkle_proof(
    leaf_hashes: list[str],
    index: int,
    hash_alg: str = DEFAULT_HASH_ALG,
) -> list[tuple[str, str]]:
    """Return sibling proof steps as (side, sibling_hex) for leaf at `index`."""
    if index < 0 or index >= len(leaf_hashes):
        raise IndexError(f"Leaf index {index} out of range for {len(leaf_hashes)} leaves.")
    level = [hash_hex(b"\x00" + bytes.fromhex(h), hash_alg=hash_alg) for h in leaf_hashes]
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
            next_level.append(hash_hex(b"\x01" + left + right, hash_alg=hash_alg))
        level = next_level
        pos //= 2
    return proof


def verify_merkle_proof(
    leaf_hash: str,
    proof: list[tuple[str, str]],
    expected_root: str,
    hash_alg: str = DEFAULT_HASH_ALG,
) -> bool:
    cur = hash_hex(b"\x00" + bytes.fromhex(leaf_hash), hash_alg=hash_alg)
    for side, sibling in proof:
        if side == "left":
            cur = hash_hex(b"\x01" + bytes.fromhex(sibling) + bytes.fromhex(cur), hash_alg=hash_alg)
        elif side == "right":
            cur = hash_hex(b"\x01" + bytes.fromhex(cur) + bytes.fromhex(sibling), hash_alg=hash_alg)
        else:
            return False
    return cur == expected_root.lower()


def create_blinded_commitment(
    subject_secret: str,
    nonce: bytes | None = None,
    hash_alg: str = DEFAULT_HASH_ALG,
) -> tuple[str, str]:
    """Create an unlinkable salted commitment to a verified subject handle.

    Returns (commitment_hex, salt_hex). Two calls for the same subject with
    fresh random salts produce completely unlinkable commitments so peers and
    model hubs cannot correlate downloads to one individual. Supports
    post-quantum 512-bit hashes (`sha3_512`, `sha512`) as well as `sha256`.
    """
    salt = nonce if nonce is not None else secrets.token_bytes(32)
    digest = hash_hex(
        b"hidingface:subject:v1:" + salt + b":" + subject_secret.encode("utf-8"),
        hash_alg=hash_alg,
    )
    return digest, salt.hex()


@dataclass(frozen=True)
class KeyPair:
    private_key_b64: str
    public_key_b64: str
    sig_alg: str = DEFAULT_SIG_ALG

    @property
    def fingerprint(self) -> str:
        return sha256_hex(base64.b64decode(self.public_key_b64))[:16]

    @classmethod
    def generate(cls, sig_alg: str = DEFAULT_SIG_ALG) -> KeyPair:
        alg = sig_alg.strip().lower()
        if alg == DEFAULT_SIG_ALG:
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
                sig_alg=DEFAULT_SIG_ALG,
            )
        if alg == PQ_SIG_ALG:
            if not _HAS_MLDSA65 or _MLDSA65PrivateKey is None:
                raise UnsupportedAlgorithmError(
                    "Native NIST FIPS 204 'ml-dsa-65' requires OpenSSL 3.5+ and cryptography with ML-DSA support."
                )
            pq_priv = _MLDSA65PrivateKey.generate()
            priv_raw = pq_priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pub_raw = pq_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            return cls(
                private_key_b64=base64.b64encode(priv_raw).decode("ascii"),
                public_key_b64=base64.b64encode(pub_raw).decode("ascii"),
                sig_alg=PQ_SIG_ALG,
            )
        if alg == HYBRID_PQ_SIG_ALG:
            if not _HAS_MLDSA65 or _MLDSA65PrivateKey is None:
                raise UnsupportedAlgorithmError(
                    "Native hybrid 'ed25519+ml-dsa-65' requires OpenSSL 3.5+ and cryptography with ML-DSA support."
                )
            ed_priv = Ed25519PrivateKey.generate()
            ed_priv_raw = ed_priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
            ed_pub_raw = ed_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            pq_priv = _MLDSA65PrivateKey.generate()
            pq_priv_raw = pq_priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pq_pub_raw = pq_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            return cls(
                private_key_b64=base64.b64encode(ed_priv_raw + pq_priv_raw).decode("ascii"),
                public_key_b64=base64.b64encode(ed_pub_raw + pq_pub_raw).decode("ascii"),
                sig_alg=HYBRID_PQ_SIG_ALG,
            )
        raise UnsupportedAlgorithmError(
            f"Cannot generate keypair for unsupported signature algorithm '{sig_alg}'."
        )


def _ed25519_sign(message: bytes, private_key_b64: str) -> str:
    raw_priv = base64.b64decode(private_key_b64)
    priv = Ed25519PrivateKey.from_private_bytes(raw_priv)
    sig = priv.sign(message)
    return base64.b64encode(sig).decode("ascii")


def _ed25519_verify(message: bytes, signature_b64: str, public_key_b64: str) -> bool:
    if not signature_b64 or not public_key_b64:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        sig = base64.b64decode(signature_b64)
        pub.verify(sig, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def _mldsa65_sign(message: bytes, private_key_b64: str) -> str:
    assert _MLDSA65PrivateKey is not None
    raw_priv = base64.b64decode(private_key_b64)
    priv = _MLDSA65PrivateKey.from_seed_bytes(raw_priv)
    sig = priv.sign(message)
    return base64.b64encode(sig).decode("ascii")


def _mldsa65_verify(message: bytes, signature_b64: str, public_key_b64: str) -> bool:
    assert _MLDSA65PublicKey is not None
    if not signature_b64 or not public_key_b64:
        return False
    try:
        pub = _MLDSA65PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        sig = base64.b64decode(signature_b64)
        pub.verify(sig, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def _hybrid_ed25519_mldsa65_sign(message: bytes, private_key_b64: str) -> str:
    assert _MLDSA65PrivateKey is not None
    raw_priv = base64.b64decode(private_key_b64)
    if len(raw_priv) <= _ED25519_PRIV_LEN:
        raise ValueError("Hybrid ed25519+ml-dsa-65 private key is truncated.")
    ed_priv = Ed25519PrivateKey.from_private_bytes(raw_priv[:_ED25519_PRIV_LEN])
    pq_priv = _MLDSA65PrivateKey.from_seed_bytes(raw_priv[_ED25519_PRIV_LEN:])
    ed_sig = ed_priv.sign(message)
    pq_sig = pq_priv.sign(message)
    return base64.b64encode(ed_sig + pq_sig).decode("ascii")


def _hybrid_ed25519_mldsa65_verify(message: bytes, signature_b64: str, public_key_b64: str) -> bool:
    assert _MLDSA65PublicKey is not None
    if not signature_b64 or not public_key_b64:
        return False
    try:
        raw_pub = base64.b64decode(public_key_b64)
        raw_sig = base64.b64decode(signature_b64)
        if len(raw_pub) <= _ED25519_PUB_LEN or len(raw_sig) <= _ED25519_SIG_LEN:
            return False
        ed_pub = Ed25519PublicKey.from_public_bytes(raw_pub[:_ED25519_PUB_LEN])
        pq_pub = _MLDSA65PublicKey.from_public_bytes(raw_pub[_ED25519_PUB_LEN:])
        ed_pub.verify(raw_sig[:_ED25519_SIG_LEN], message)
        pq_pub.verify(raw_sig[_ED25519_SIG_LEN:], message)
        return True
    except (InvalidSignature, ValueError):
        return False


_SIG_LOCK = threading.Lock()
_BUILTIN_SIG_ALGS: frozenset[str] = (
    frozenset({DEFAULT_SIG_ALG, PQ_SIG_ALG, HYBRID_PQ_SIG_ALG})
    if _HAS_MLDSA65
    else frozenset({DEFAULT_SIG_ALG})
)
_SIG_REGISTRY: dict[str, tuple[SignFn, VerifyFn]] = {
    DEFAULT_SIG_ALG: (_ed25519_sign, _ed25519_verify),
}
if _HAS_MLDSA65:
    _SIG_REGISTRY[PQ_SIG_ALG] = (_mldsa65_sign, _mldsa65_verify)
    _SIG_REGISTRY[HYBRID_PQ_SIG_ALG] = (_hybrid_ed25519_mldsa65_sign, _hybrid_ed25519_mldsa65_verify)


def register_signature_algorithm(name: str, sign_fn: SignFn, verify_fn: VerifyFn) -> None:
    """Register a pluggable signature scheme (for example NIST SLH-DSA or custom hybrid PQ)."""
    alg = name.strip().lower()
    if not alg or len(alg) > 64:
        raise ValueError("Signature algorithm name must be 1 to 64 characters.")
    if alg in _BUILTIN_SIG_ALGS:
        raise ValueError(f"Cannot override built-in signature algorithm '{alg}'.")
    with _SIG_LOCK:
        _SIG_REGISTRY[alg] = (sign_fn, verify_fn)


def unregister_signature_algorithm(name: str) -> bool:
    """Remove a previously registered custom signature algorithm."""
    alg = name.strip().lower()
    if alg in _BUILTIN_SIG_ALGS:
        raise ValueError(f"Cannot remove built-in signature algorithm '{alg}'.")
    with _SIG_LOCK:
        return _SIG_REGISTRY.pop(alg, None) is not None


def supported_signature_algorithms() -> tuple[str, ...]:
    with _SIG_LOCK:
        return tuple(sorted(_SIG_REGISTRY.keys()))


def sign_payload(
    payload: dict[str, Any],
    private_key_b64: str,
    sig_alg: str = DEFAULT_SIG_ALG,
) -> str:
    alg = sig_alg.strip().lower()
    with _SIG_LOCK:
        entry = _SIG_REGISTRY.get(alg)
    if entry is None:
        raise UnsupportedAlgorithmError(
            f"Unsupported signature algorithm '{sig_alg}'; supported: {list(supported_signature_algorithms())}."
        )
    sign_fn, _ = entry
    return sign_fn(canonical_json_bytes(payload), private_key_b64)


def verify_payload(
    payload: dict[str, Any],
    signature_b64: str,
    public_key_b64: str,
    sig_alg: str = DEFAULT_SIG_ALG,
) -> bool:
    alg = sig_alg.strip().lower()
    with _SIG_LOCK:
        entry = _SIG_REGISTRY.get(alg)
    if entry is None:
        raise UnsupportedAlgorithmError(
            f"Unsupported signature algorithm '{sig_alg}'; supported: {list(supported_signature_algorithms())}."
        )
    if not signature_b64 or not public_key_b64:
        return False
    _, verify_fn = entry
    return bool(verify_fn(canonical_json_bytes(payload), signature_b64, public_key_b64))
