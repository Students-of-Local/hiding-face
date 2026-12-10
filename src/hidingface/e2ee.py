"""End-to-End Hybrid Post-Quantum Encryption (X25519 + NIST FIPS 203 ML-KEM-768 + AES-256-GCM).

Protects all requests, uploaded data files, messages, reasoning traces, and
private training datasets both in transit (even across untrusted or
TLS-terminating relays) and at rest (`LocalEncryptedVault`):

- Hybrid KEM: `x25519+ml-kem-768` (RFC 7748 X25519 + NIST FIPS 203 ML-KEM-768)
  on OpenSSL 3.5+ / `cryptography>=45`, with clean `x25519` fallback on older
  OpenSSL builds.
- Key Derivation: HKDF-SHA3-256 binding both shared secrets, ephemeral public
  key, random salt, and domain-separated AAD.
- Authenticated Cipher: AES-256-GCM (12-byte CSPRNG nonce, 128-bit auth tag).
- Fail-Closed: any tampered ciphertext, wrong AAD, or wrong recipient key
  raises `EncryptionError` immediately.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from hidingface._io import atomic_write_bytes, atomic_write_text, file_lock
from hidingface.crypto import canonical_json_bytes, sha256_hex

_MLKEM768PrivateKey: Any = None
_MLKEM768PublicKey: Any = None
try:
    from cryptography.hazmat.primitives.asymmetric.mlkem import (
        MLKEM768PrivateKey as _mlkem_priv,
        MLKEM768PublicKey as _mlkem_pub,
    )
    _MLKEM768PrivateKey = _mlkem_priv
    _MLKEM768PublicKey = _mlkem_pub
    _HAS_MLKEM768 = True
except Exception:  # pragma: no cover - fallback on OpenSSL < 3.5
    _HAS_MLKEM768 = False

CLASSICAL_KEM_ALG = "x25519"
HYBRID_PQ_KEM_ALG = "x25519+ml-kem-768"
_X25519_KEY_LEN = 32


class EncryptionError(ValueError):
    """Raised fail-closed when E2EE encryption, decapsulation, or decryption fails."""


def pq_kem_native_available() -> bool:
    """Return True when native NIST FIPS 203 ML-KEM-768 is active."""
    return _HAS_MLKEM768


def default_kem_alg() -> str:
    return HYBRID_PQ_KEM_ALG if _HAS_MLKEM768 else CLASSICAL_KEM_ALG


def supported_kem_algorithms() -> tuple[str, ...]:
    return (CLASSICAL_KEM_ALG, HYBRID_PQ_KEM_ALG) if _HAS_MLKEM768 else (CLASSICAL_KEM_ALG,)


@dataclass(frozen=True)
class HybridKemKeyPair:
    """Keypair for X25519 or Hybrid X25519 + NIST FIPS 203 ML-KEM-768 E2EE."""

    private_key_b64: str
    public_key_b64: str
    kem_alg: str = HYBRID_PQ_KEM_ALG

    @property
    def fingerprint(self) -> str:
        return sha256_hex(base64.b64decode(self.public_key_b64))[:16]

    @classmethod
    def generate(cls, kem_alg: str | None = None) -> HybridKemKeyPair:
        alg = (kem_alg or default_kem_alg()).strip().lower()
        x_priv = X25519PrivateKey.generate()
        x_priv_raw = x_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        x_pub_raw = x_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        if alg == CLASSICAL_KEM_ALG:
            return cls(
                private_key_b64=base64.b64encode(x_priv_raw).decode("ascii"),
                public_key_b64=base64.b64encode(x_pub_raw).decode("ascii"),
                kem_alg=CLASSICAL_KEM_ALG,
            )
        if alg == HYBRID_PQ_KEM_ALG:
            if not _HAS_MLKEM768 or _MLKEM768PrivateKey is None:
                raise EncryptionError("Native NIST FIPS 203 ML-KEM-768 requires OpenSSL 3.5+.")
            pq_priv = _MLKEM768PrivateKey.generate()
            pq_seed_raw = pq_priv.private_bytes_raw()
            pq_pub_raw = pq_priv.public_key().public_bytes_raw()
            return cls(
                private_key_b64=base64.b64encode(x_priv_raw + pq_seed_raw).decode("ascii"),
                public_key_b64=base64.b64encode(x_pub_raw + pq_pub_raw).decode("ascii"),
                kem_alg=HYBRID_PQ_KEM_ALG,
            )
        raise EncryptionError(f"Unsupported KEM algorithm '{alg}'.")

    def save(self, path: Path) -> None:
        with file_lock(path):
            atomic_write_text(
                path,
                json.dumps(
                    {
                        "private_key_b64": self.private_key_b64,
                        "public_key_b64": self.public_key_b64,
                        "kem_alg": self.kem_alg,
                    },
                    indent=2,
                )
                + "\n",
            )
            path.chmod(0o600)

    @classmethod
    def load(cls, path: Path) -> HybridKemKeyPair:
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            private_key_b64=str(data["private_key_b64"]),
            public_key_b64=str(data["public_key_b64"]),
            kem_alg=str(data.get("kem_alg", default_kem_alg())).strip().lower(),
        )


@dataclass(frozen=True)
class EncryptedEnvelope:
    """Self-contained AEAD encrypted envelope for requests, files, traces, and training data."""

    kem_alg: str
    ephemeral_x25519_pub_b64: str
    mlkem_ciphertext_b64: str
    nonce_b64: str
    ciphertext_b64: str
    aad_b64: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "kem_alg": self.kem_alg,
            "ephemeral_x25519_pub_b64": self.ephemeral_x25519_pub_b64,
            "mlkem_ciphertext_b64": self.mlkem_ciphertext_b64,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
            "aad_b64": self.aad_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EncryptedEnvelope:
        return cls(
            kem_alg=str(data["kem_alg"]).strip().lower(),
            ephemeral_x25519_pub_b64=str(data["ephemeral_x25519_pub_b64"]),
            mlkem_ciphertext_b64=str(data.get("mlkem_ciphertext_b64", "")),
            nonce_b64=str(data["nonce_b64"]),
            ciphertext_b64=str(data["ciphertext_b64"]),
            aad_b64=str(data.get("aad_b64", "")),
        )


def _derive_aead_key(shared_secret: bytes, salt: bytes, aad: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA3_256(),
        length=32,
        salt=salt,
        info=b"hidingface:e2ee:v1:" + aad,
    )
    return hkdf.derive(shared_secret)


def seal_envelope(
    plaintext: bytes,
    recipient_public_key_b64: str,
    recipient_kem_alg: str = HYBRID_PQ_KEM_ALG,
    aad: bytes = b"",
) -> EncryptedEnvelope:
    """Encrypt `plaintext` end-to-end to a recipient's X25519 or Hybrid ML-KEM-768 public key."""
    alg = recipient_kem_alg.strip().lower()
    raw_pub = base64.b64decode(recipient_public_key_b64)
    if len(raw_pub) < _X25519_KEY_LEN:
        raise EncryptionError("Recipient public key is truncated.")

    eph_x = X25519PrivateKey.generate()
    eph_x_pub_raw = eph_x.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    rec_x_pub = X25519PublicKey.from_public_bytes(raw_pub[:_X25519_KEY_LEN])
    ss_x = eph_x.exchange(rec_x_pub)

    mlkem_ct_b64 = ""
    if alg == CLASSICAL_KEM_ALG:
        combined_ss = ss_x
    elif alg == HYBRID_PQ_KEM_ALG:
        if not _HAS_MLKEM768 or _MLKEM768PublicKey is None:
            raise EncryptionError("Hybrid ML-KEM-768 requires OpenSSL 3.5+.")
        pq_pub_raw = raw_pub[_X25519_KEY_LEN:]
        if not pq_pub_raw:
            raise EncryptionError("Hybrid KEM public key is missing ML-KEM-768 component.")
        pq_pub = _MLKEM768PublicKey.from_public_bytes(pq_pub_raw)
        ss_pq, ct_pq = pq_pub.encapsulate()
        mlkem_ct_b64 = base64.b64encode(ct_pq).decode("ascii")
        combined_ss = ss_x + ss_pq
    else:
        raise EncryptionError(f"Unsupported recipient KEM algorithm '{alg}'.")

    nonce = secrets.token_bytes(12)
    key = _derive_aead_key(combined_ss, salt=nonce + eph_x_pub_raw, aad=aad)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return EncryptedEnvelope(
        kem_alg=alg,
        ephemeral_x25519_pub_b64=base64.b64encode(eph_x_pub_raw).decode("ascii"),
        mlkem_ciphertext_b64=mlkem_ct_b64,
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        aad_b64=base64.b64encode(aad).decode("ascii") if aad else "",
    )


def open_envelope(
    envelope: EncryptedEnvelope,
    recipient_keypair: HybridKemKeyPair,
    expected_aad: bytes = b"",
) -> bytes:
    """Authenticate and decrypt an `EncryptedEnvelope` fail-closed."""
    alg = envelope.kem_alg.strip().lower()
    if alg != recipient_keypair.kem_alg.strip().lower():
        raise EncryptionError(
            f"KEM algorithm mismatch: envelope uses '{alg}', keypair uses '{recipient_keypair.kem_alg}'."
        )
    aad = base64.b64decode(envelope.aad_b64) if envelope.aad_b64 else b""
    if expected_aad and aad != expected_aad:
        raise EncryptionError("Envelope AAD mismatch (context substitution rejected).")

    raw_priv = base64.b64decode(recipient_keypair.private_key_b64)
    eph_x_pub_raw = base64.b64decode(envelope.ephemeral_x25519_pub_b64)
    nonce = base64.b64decode(envelope.nonce_b64)
    ciphertext = base64.b64decode(envelope.ciphertext_b64)

    try:
        x_priv = X25519PrivateKey.from_private_bytes(raw_priv[:_X25519_KEY_LEN])
        ss_x = x_priv.exchange(X25519PublicKey.from_public_bytes(eph_x_pub_raw))
        if alg == CLASSICAL_KEM_ALG:
            combined_ss = ss_x
        elif alg == HYBRID_PQ_KEM_ALG:
            if not _HAS_MLKEM768 or _MLKEM768PrivateKey is None:
                raise EncryptionError("Hybrid ML-KEM-768 requires OpenSSL 3.5+.")
            pq_priv = _MLKEM768PrivateKey.from_seed_bytes(raw_priv[_X25519_KEY_LEN:])
            ct_pq = base64.b64decode(envelope.mlkem_ciphertext_b64)
            ss_pq = pq_priv.decapsulate(ct_pq)
            combined_ss = ss_x + ss_pq
        else:
            raise EncryptionError(f"Unsupported KEM algorithm '{alg}'.")

        key = _derive_aead_key(combined_ss, salt=nonce + eph_x_pub_raw, aad=aad)
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except EncryptionError:
        raise
    except (InvalidTag, ValueError) as exc:
        raise EncryptionError(f"Encrypted envelope authentication/decryption failed: {exc}") from exc


def seal_json(
    obj: dict[str, Any],
    recipient_public_key_b64: str,
    recipient_kem_alg: str = HYBRID_PQ_KEM_ALG,
    aad: bytes = b"",
) -> EncryptedEnvelope:
    return seal_envelope(
        canonical_json_bytes(obj),
        recipient_public_key_b64=recipient_public_key_b64,
        recipient_kem_alg=recipient_kem_alg,
        aad=aad,
    )


def open_json(
    envelope: EncryptedEnvelope,
    recipient_keypair: HybridKemKeyPair,
    expected_aad: bytes = b"",
) -> dict[str, Any]:
    raw = open_envelope(envelope, recipient_keypair, expected_aad=expected_aad)
    return json.loads(raw.decode("utf-8"))


def encrypt_file_for_peer(
    source_path: Path,
    dest_envelope_path: Path,
    recipient_public_key_b64: str,
    recipient_kem_alg: str = HYBRID_PQ_KEM_ALG,
    purpose: str = "file_upload",
) -> dict[str, Any]:
    """Encrypt an uploaded data file or private training dataset end-to-end for a peer."""
    data = source_path.expanduser().resolve().read_bytes()
    aad = f"hidingface:file:v1:{purpose}".encode("utf-8")
    payload = {
        "filename": source_path.name,
        "purpose": purpose,
        "sha256": sha256_hex(data),
        "content_b64": base64.b64encode(data).decode("ascii"),
    }
    env = seal_json(payload, recipient_public_key_b64, recipient_kem_alg=recipient_kem_alg, aad=aad)
    encoded = json.dumps(env.to_dict(), indent=2, sort_keys=True) + "\n"
    atomic_write_text(dest_envelope_path, encoded)
    return {
        "envelope_path": str(dest_envelope_path),
        "kem_alg": env.kem_alg,
        "ciphertext_sha256": sha256_hex(encoded.encode("utf-8")),
        "plaintext_bytes": len(data),
    }


def decrypt_file_from_peer(
    envelope_path: Path,
    recipient_keypair: HybridKemKeyPair,
    dest_dir: Path,
    purpose: str = "file_upload",
) -> Path:
    """Authenticate and decrypt a peer-encrypted uploaded file or training dataset."""
    env = EncryptedEnvelope.from_dict(json.loads(envelope_path.read_text(encoding="utf-8")))
    aad = f"hidingface:file:v1:{purpose}".encode("utf-8")
    payload = open_json(env, recipient_keypair, expected_aad=aad)
    raw = base64.b64decode(payload["content_b64"])
    if sha256_hex(raw) != str(payload["sha256"]).lower():
        raise EncryptionError("Decrypted file SHA-256 mismatch.")
    safe_name = Path(str(payload["filename"])).name
    if not safe_name or safe_name in (".", ".."):
        raise EncryptionError("Invalid filename inside encrypted envelope.")
    out_path = dest_dir.expanduser().resolve() / safe_name
    atomic_write_bytes(out_path, raw)
    return out_path


class LocalEncryptedVault:
    """AES-256-GCM at-rest encrypted vault for reasoning traces, messages, files, and training data.

    Protects every sensitive local record with a unique random 96-bit nonce and
    authenticated AAD bound to the record ID and kind so raw disk reads expose
    zero plaintext prompts, reasoning traces, messages, or uploaded files.
    """

    def __init__(self, root: Path) -> None:
        self.root = root.expanduser().resolve()
        self.records_dir = self.root / "records"
        self.master_key_path = self.root / "vault_master.key"
        self.records_dir.mkdir(parents=True, exist_ok=True)
        self._master_key = self._load_or_create_master_key()

    def _load_or_create_master_key(self) -> bytes:
        if self.master_key_path.is_file():
            raw = base64.b64decode(self.master_key_path.read_text(encoding="utf-8").strip())
            if len(raw) != 32:
                raise EncryptionError("Vault master key is corrupted.")
            return raw
        key = secrets.token_bytes(32)
        with file_lock(self.master_key_path):
            atomic_write_text(self.master_key_path, base64.b64encode(key).decode("ascii") + "\n")
            self.master_key_path.chmod(0o600)
        return key

    def put_record(self, kind: str, data: bytes | dict[str, Any], record_id: str | None = None) -> str:
        """Encrypt and store a reasoning trace, message, uploaded file, or training dataset."""
        rid = record_id or f"vrec_{secrets.token_hex(12)}"
        if isinstance(data, dict):
            is_json = True
            plaintext = canonical_json_bytes(data)
        else:
            is_json = False
            plaintext = bytes(data)
        aad = f"hidingface:vault:v1:{kind}:{rid}".encode("utf-8")
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self._master_key).encrypt(nonce, plaintext, aad)
        envelope = {
            "record_id": rid,
            "kind": kind,
            "is_json": is_json,
            "created_at": int(time.time()),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        }
        atomic_write_text(
            self.records_dir / f"{rid}.enc.json",
            json.dumps(envelope, indent=2, sort_keys=True) + "\n",
        )
        return rid

    def get_record(self, record_id: str) -> tuple[str, bytes | dict[str, Any]]:
        """Authenticate and decrypt a stored vault record fail-closed."""
        p = self.records_dir / f"{record_id}.enc.json"
        if not p.is_file():
            raise FileNotFoundError(f"Vault record '{record_id}' not found.")
        env = json.loads(p.read_text(encoding="utf-8"))
        kind = str(env["kind"])
        aad = f"hidingface:vault:v1:{kind}:{record_id}".encode("utf-8")
        nonce = base64.b64decode(env["nonce_b64"])
        ct = base64.b64decode(env["ciphertext_b64"])
        try:
            pt = AESGCM(self._master_key).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise EncryptionError(f"Vault record '{record_id}' failed AES-256-GCM integrity check.") from exc
        if env.get("is_json"):
            return kind, json.loads(pt.decode("utf-8"))
        return kind, pt

    def list_record_ids(self) -> list[str]:
        return sorted(p.name.removesuffix(".enc.json") for p in self.records_dir.glob("*.enc.json"))
