"""Pseudonymous Seeder Reputation, Anti-Leeching, Leaderboard, and Mask Rotation.

Provides privacy-preserving swarm incentives with zero PII and zero cross-mask
traceability:
- Seeders earn trust score for verified non-corrupt chunk deliveries and are
  slashed if they serve corrupted data or unsafe artifacts.
- High-trust seeders appear on a pseudonymous leaderboard using only an opaque
  mask ID, chosen pseudonym, and trust tier (never real names or IP addresses).
- `change_mask()` lets any seeder rotate to a brand-new pseudonym and fresh
  keypair, wipe their old seeding history, and carry over their quantized
  secret trust score via a nullifier-protected `MaskRotationCertificate`:
    * `spent_nullifier` prevents cloning/double-claiming one trust score.
    * `quantized_trust_score` (bucketed to 50-point bands) + optional
      `activates_at` delay window breaks exact-score timing correlation on
      public leaderboards.
    * Zero link between `old_mask_id` and `new_mask_id` is stored in the
      leaderboard or new identity profile.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hidingface._io import atomic_write_text, file_lock
from hidingface.crypto import (
    DEFAULT_SIG_ALG,
    KeyPair,
    UnsupportedAlgorithmError,
    canonical_json_bytes,
    hash_hex,
    sign_payload,
    verify_payload,
)

TRUST_QUANTIZATION_STEP = 50


class ReputationError(ValueError):
    """Raised when a seeder receipt, mask proof, or mask rotation fails verification."""


def quantize_trust_score(score: int, step: int = TRUST_QUANTIZATION_STEP) -> int:
    """Round trust score down to a coarse bucket to defeat exact-score timing correlation."""
    if score <= 0:
        return 0
    if step <= 1:
        return score
    return (score // step) * step


def trust_tier_badge(score: int) -> str:
    if score >= 1000:
        return "Sentinel"
    if score >= 300:
        return "Archivist"
    if score >= 50:
        return "Seeder"
    return "Newcomer"


def compute_epoch_nullifier(master_secret_hex: str, epoch: int) -> str:
    """Derive a one-time epoch nullifier without revealing master_secret or old_mask_id."""
    raw = f"hidingface:mask:nullifier:v1:{master_secret_hex}:{epoch}".encode("utf-8")
    return hash_hex(raw, hash_alg="sha3_256")


@dataclass
class SeederIdentity:
    """Local-only seeder mask and secret master seed (stored 0600 on disk)."""

    master_secret_hex: str
    epoch: int
    mask_id: str
    pseudonym: str
    keypair: KeyPair
    trust_score: int = 0
    verified_chunks_seeded: int = 0
    verified_bytes_seeded: int = 0
    history_reset_count: int = 0

    @classmethod
    def create(cls, pseudonym: str, sig_alg: str = DEFAULT_SIG_ALG) -> SeederIdentity:
        clean = pseudonym.strip()
        if not clean or len(clean) > 48:
            raise ValueError("Pseudonym must be 1 to 48 characters.")
        kp = KeyPair.generate(sig_alg=sig_alg)
        return cls(
            master_secret_hex=secrets.token_hex(32),
            epoch=0,
            mask_id=f"mask_{secrets.token_hex(8)}",
            pseudonym=clean,
            keypair=kp,
            trust_score=0,
            verified_chunks_seeded=0,
            verified_bytes_seeded=0,
            history_reset_count=0,
        )

    @property
    def current_nullifier(self) -> str:
        return compute_epoch_nullifier(self.master_secret_hex, self.epoch)

    def to_dict(self) -> dict[str, Any]:
        return {
            "master_secret_hex": self.master_secret_hex,
            "epoch": self.epoch,
            "mask_id": self.mask_id,
            "pseudonym": self.pseudonym,
            "private_key_b64": self.keypair.private_key_b64,
            "public_key_b64": self.keypair.public_key_b64,
            "sig_alg": self.keypair.sig_alg,
            "trust_score": self.trust_score,
            "verified_chunks_seeded": self.verified_chunks_seeded,
            "verified_bytes_seeded": self.verified_bytes_seeded,
            "history_reset_count": self.history_reset_count,
        }

    def public_summary(self) -> dict[str, Any]:
        """Safe public view containing zero secrets and zero old-mask links."""
        return {
            "mask_id": self.mask_id,
            "pseudonym": self.pseudonym,
            "public_key_fingerprint": self.keypair.fingerprint,
            "sig_alg": self.keypair.sig_alg,
            "trust_score": self.trust_score,
            "badge": trust_tier_badge(self.trust_score),
            "verified_chunks_seeded": self.verified_chunks_seeded,
            "verified_bytes_seeded": self.verified_bytes_seeded,
        }

    def save(self, path: Path) -> None:
        with file_lock(path):
            atomic_write_text(path, json.dumps(self.to_dict(), indent=2) + "\n")
            path.chmod(0o600)

    @classmethod
    def load(cls, path: Path) -> SeederIdentity:
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            master_secret_hex=str(data["master_secret_hex"]),
            epoch=int(data["epoch"]),
            mask_id=str(data["mask_id"]),
            pseudonym=str(data["pseudonym"]),
            keypair=KeyPair(
                private_key_b64=str(data["private_key_b64"]),
                public_key_b64=str(data["public_key_b64"]),
                sig_alg=str(data.get("sig_alg", DEFAULT_SIG_ALG)),
            ),
            trust_score=int(data.get("trust_score", 0)),
            verified_chunks_seeded=int(data.get("verified_chunks_seeded", 0)),
            verified_bytes_seeded=int(data.get("verified_bytes_seeded", 0)),
            history_reset_count=int(data.get("history_reset_count", 0)),
        )


@dataclass(frozen=True)
class SeederMaskProof:
    """Short-lived signed proof sent in `X-HidingFace-Seeder-Proof` to bypass anti-leech throttles."""

    mask_id: str
    public_key_b64: str
    nonce: str
    issued_at: int
    signature: str = ""
    sig_alg: str = DEFAULT_SIG_ALG

    def signable_payload(self) -> dict[str, Any]:
        p: dict[str, Any] = {
            "mask_id": self.mask_id,
            "public_key_b64": self.public_key_b64,
            "nonce": self.nonce,
            "issued_at": self.issued_at,
        }
        if self.sig_alg != DEFAULT_SIG_ALG:
            p["sig_alg"] = self.sig_alg
        return p

    def to_dict(self) -> dict[str, Any]:
        out = self.signable_payload()
        out["signature"] = self.signature
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SeederMaskProof:
        return cls(
            mask_id=str(data["mask_id"]),
            public_key_b64=str(data["public_key_b64"]),
            nonce=str(data["nonce"]),
            issued_at=int(data["issued_at"]),
            signature=str(data.get("signature", "")),
            sig_alg=str(data.get("sig_alg", DEFAULT_SIG_ALG)).strip().lower(),
        )


def create_seeder_mask_proof(identity: SeederIdentity, now: int | None = None) -> SeederMaskProof:
    ts = int(time.time()) if now is None else int(now)
    unsigned = SeederMaskProof(
        mask_id=identity.mask_id,
        public_key_b64=identity.keypair.public_key_b64,
        nonce=secrets.token_hex(12),
        issued_at=ts,
        signature="",
        sig_alg=identity.keypair.sig_alg,
    )
    sig = sign_payload(unsigned.signable_payload(), identity.keypair.private_key_b64, sig_alg=identity.keypair.sig_alg)
    return SeederMaskProof(
        mask_id=unsigned.mask_id,
        public_key_b64=unsigned.public_key_b64,
        nonce=unsigned.nonce,
        issued_at=unsigned.issued_at,
        signature=sig,
        sig_alg=unsigned.sig_alg,
    )


def encode_seeder_proof_header(proof: SeederMaskProof) -> str:
    return base64.urlsafe_b64encode(canonical_json_bytes(proof.to_dict())).decode("ascii")


def decode_seeder_proof_header(raw_header: str) -> SeederMaskProof:
    try:
        raw = base64.urlsafe_b64decode(raw_header.encode("ascii"))
        if len(raw) > 16384:
            raise ReputationError("Seeder proof header exceeds 16 KiB limit.")
        return SeederMaskProof.from_dict(json.loads(raw.decode("utf-8")))
    except ReputationError:
        raise
    except Exception as exc:
        raise ReputationError(f"Malformed seeder proof header: {exc}") from exc


def verify_seeder_mask_proof(
    proof: SeederMaskProof,
    expected_public_key_b64: str,
    max_age_seconds: int = 300,
    now: int | None = None,
) -> None:
    current = int(time.time()) if now is None else int(now)
    if proof.public_key_b64 != expected_public_key_b64:
        raise ReputationError("Seeder proof public key does not match registered mask.")
    if abs(current - proof.issued_at) > max_age_seconds:
        raise ReputationError("Seeder proof timestamp is outside valid window.")
    try:
        ok = verify_payload(
            proof.signable_payload(), proof.signature, expected_public_key_b64, sig_alg=proof.sig_alg
        )
    except UnsupportedAlgorithmError as exc:
        raise ReputationError(str(exc)) from exc
    if not ok:
        raise ReputationError("Seeder proof cryptographic signature failed.")


@dataclass(frozen=True)
class MaskRotationCertificate:
    """Unlinkable trust-score carryover certificate issued during `change_mask()`.

    Carries ZERO reference to `old_mask_id` or `old_pseudonym`. Prevents trust
    score cloning via single-use `spent_nullifier` and breaks timing correlation
    via `quantized_trust_score` + `activates_at`.
    """

    new_mask_id: str
    new_pseudonym: str
    new_public_key_b64: str
    new_sig_alg: str
    quantized_trust_score: int
    spent_nullifier: str
    notary_id: str
    issued_at: int
    activates_at: int
    notary_signature: str = ""
    notary_sig_alg: str = DEFAULT_SIG_ALG

    def signable_payload(self) -> dict[str, Any]:
        p: dict[str, Any] = {
            "new_mask_id": self.new_mask_id,
            "new_pseudonym": self.new_pseudonym,
            "new_public_key_b64": self.new_public_key_b64,
            "new_sig_alg": self.new_sig_alg,
            "quantized_trust_score": self.quantized_trust_score,
            "spent_nullifier": self.spent_nullifier,
            "notary_id": self.notary_id,
            "issued_at": self.issued_at,
            "activates_at": self.activates_at,
        }
        if self.notary_sig_alg != DEFAULT_SIG_ALG:
            p["notary_sig_alg"] = self.notary_sig_alg
        return p

    def to_dict(self) -> dict[str, Any]:
        out = self.signable_payload()
        out["notary_signature"] = self.notary_signature
        return out


class TrustNotary:
    """Blind trust-carryover notary for unlinkable `change_mask()` rotations."""

    def __init__(self, notary_id: str, keypair: KeyPair) -> None:
        self.notary_id = notary_id
        self.keypair = keypair

    def issue_rotation_certificate(
        self,
        new_mask_id: str,
        new_pseudonym: str,
        new_public_key_b64: str,
        new_sig_alg: str,
        earned_trust_score: int,
        spent_nullifier: str,
        quantize_step: int = TRUST_QUANTIZATION_STEP,
        delay_seconds: int = 0,
        now: int | None = None,
    ) -> MaskRotationCertificate:
        ts = int(time.time()) if now is None else int(now)
        carried = quantize_trust_score(max(0, int(earned_trust_score)), step=quantize_step)
        unsigned = MaskRotationCertificate(
            new_mask_id=new_mask_id,
            new_pseudonym=new_pseudonym,
            new_public_key_b64=new_public_key_b64,
            new_sig_alg=new_sig_alg,
            quantized_trust_score=carried,
            spent_nullifier=spent_nullifier,
            notary_id=self.notary_id,
            issued_at=ts,
            activates_at=ts + max(0, int(delay_seconds)),
            notary_signature="",
            notary_sig_alg=self.keypair.sig_alg,
        )
        sig = sign_payload(
            unsigned.signable_payload(),
            self.keypair.private_key_b64,
            sig_alg=self.keypair.sig_alg,
        )
        return MaskRotationCertificate(
            new_mask_id=unsigned.new_mask_id,
            new_pseudonym=unsigned.new_pseudonym,
            new_public_key_b64=unsigned.new_public_key_b64,
            new_sig_alg=unsigned.new_sig_alg,
            quantized_trust_score=unsigned.quantized_trust_score,
            spent_nullifier=unsigned.spent_nullifier,
            notary_id=unsigned.notary_id,
            issued_at=unsigned.issued_at,
            activates_at=unsigned.activates_at,
            notary_signature=sig,
            notary_sig_alg=unsigned.notary_sig_alg,
        )


@dataclass
class LeaderboardEntry:
    mask_id: str
    pseudonym: str
    public_key_b64: str
    sig_alg: str
    trust_score: int
    verified_chunks_seeded: int
    verified_bytes_seeded: int
    slashed_events: int = 0
    history_reset: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "mask_id": self.mask_id,
            "pseudonym": self.pseudonym,
            "public_key_b64": self.public_key_b64,
            "sig_alg": self.sig_alg,
            "trust_score": self.trust_score,
            "badge": trust_tier_badge(self.trust_score),
            "verified_chunks_seeded": self.verified_chunks_seeded,
            "verified_bytes_seeded": self.verified_bytes_seeded,
            "slashed_events": self.slashed_events,
            "history_reset": self.history_reset,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LeaderboardEntry:
        return cls(
            mask_id=str(data["mask_id"]),
            pseudonym=str(data["pseudonym"]),
            public_key_b64=str(data["public_key_b64"]),
            sig_alg=str(data.get("sig_alg", DEFAULT_SIG_ALG)),
            trust_score=int(data.get("trust_score", 0)),
            verified_chunks_seeded=int(data.get("verified_chunks_seeded", 0)),
            verified_bytes_seeded=int(data.get("verified_bytes_seeded", 0)),
            slashed_events=int(data.get("slashed_events", 0)),
            history_reset=bool(data.get("history_reset", False)),
        )


class PseudonymLeaderboard:
    """Zero-PII pseudonymous seeder trust leaderboard with nullifier-guarded mask rotation."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._entries: dict[str, LeaderboardEntry] = {}
        self._spent_nullifiers: set[str] = set()
        self._load_internal()

    def _load_internal(self) -> None:
        if not self.path.is_file():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self._entries = {
            e["mask_id"]: LeaderboardEntry.from_dict(e) for e in data.get("entries", [])
        }
        self._spent_nullifiers = {str(n) for n in data.get("spent_nullifiers", [])}

    def _save_internal(self) -> None:
        payload = {
            "entries": [e.to_dict() for e in self.ranked()],
            "spent_nullifiers": sorted(self._spent_nullifiers),
        }
        atomic_write_text(self.path, json.dumps(payload, indent=2) + "\n")

    def register_mask(self, identity: SeederIdentity) -> LeaderboardEntry:
        with file_lock(self.path):
            self._load_internal()
            entry = LeaderboardEntry(
                mask_id=identity.mask_id,
                pseudonym=identity.pseudonym,
                public_key_b64=identity.keypair.public_key_b64,
                sig_alg=identity.keypair.sig_alg,
                trust_score=identity.trust_score,
                verified_chunks_seeded=identity.verified_chunks_seeded,
                verified_bytes_seeded=identity.verified_bytes_seeded,
            )
            self._entries[entry.mask_id] = entry
            self._save_internal()
            return entry

    def get_entry(self, mask_id: str) -> LeaderboardEntry | None:
        return self._entries.get(mask_id)

    def record_verified_seed(self, mask_id: str, chunks: int, num_bytes: int) -> LeaderboardEntry:
        if chunks <= 0 or num_bytes < 0:
            raise ReputationError("Seed credit must record positive verified chunks.")
        with file_lock(self.path):
            self._load_internal()
            entry = self._entries.get(mask_id)
            if entry is None:
                raise ReputationError(f"Unknown seeder mask_id '{mask_id}'.")
            # Score awards +5 per verified chunk + 1 per MiB seeded
            delta = chunks * 5 + (num_bytes // (1024 * 1024))
            entry.verified_chunks_seeded += chunks
            entry.verified_bytes_seeded += num_bytes
            entry.trust_score += delta
            self._save_internal()
            return entry

    def slash_mask(self, mask_id: str, penalty: int = 200) -> LeaderboardEntry:
        """Heavily penalize a mask caught serving corrupted chunks or malicious artifacts."""
        with file_lock(self.path):
            self._load_internal()
            entry = self._entries.get(mask_id)
            if entry is None:
                raise ReputationError(f"Unknown seeder mask_id '{mask_id}'.")
            entry.trust_score = max(0, entry.trust_score - abs(penalty))
            entry.slashed_events += 1
            self._save_internal()
            return entry

    def retire_mask(self, mask_id: str) -> bool:
        """Delete an old mask's public history entry cleanly without linking it to any new mask."""
        with file_lock(self.path):
            self._load_internal()
            removed = self._entries.pop(mask_id, None) is not None
            if removed:
                self._save_internal()
            return removed

    def apply_mask_rotation(
        self,
        cert: MaskRotationCertificate,
        trusted_notaries: dict[str, str],
        now: int | None = None,
    ) -> LeaderboardEntry:
        """Credit a newly rotated mask with its quantized trust score after verifying notary + nullifier."""
        current = int(time.time()) if now is None else int(now)
        notary_pub = trusted_notaries.get(cert.notary_id)
        if not notary_pub:
            raise ReputationError(f"Mask rotation notary '{cert.notary_id}' is not trusted.")
        try:
            sig_ok = verify_payload(
                cert.signable_payload(),
                cert.notary_signature,
                notary_pub,
                sig_alg=cert.notary_sig_alg,
            )
        except UnsupportedAlgorithmError as exc:
            raise ReputationError(str(exc)) from exc
        if not sig_ok:
            raise ReputationError("Mask rotation certificate signature verification failed.")
        if current < cert.activates_at:
            raise ReputationError(
                f"Mask rotation certificate is still in anti-correlation delay window until {cert.activates_at}."
            )

        with file_lock(self.path):
            self._load_internal()
            if cert.spent_nullifier in self._spent_nullifiers:
                raise ReputationError("Mask rotation nullifier already spent (trust score cloning rejected).")
            if cert.new_mask_id in self._entries:
                raise ReputationError(f"Mask ID '{cert.new_mask_id}' is already registered.")
            self._spent_nullifiers.add(cert.spent_nullifier)
            entry = LeaderboardEntry(
                mask_id=cert.new_mask_id,
                pseudonym=cert.new_pseudonym,
                public_key_b64=cert.new_public_key_b64,
                sig_alg=cert.new_sig_alg,
                trust_score=cert.quantized_trust_score,
                verified_chunks_seeded=0,
                verified_bytes_seeded=0,
                slashed_events=0,
                history_reset=True,
            )
            self._entries[entry.mask_id] = entry
            self._save_internal()
            return entry

    def ranked(self, limit: int = 50) -> list[LeaderboardEntry]:
        ordered = sorted(
            self._entries.values(),
            key=lambda e: (-e.trust_score, -e.verified_chunks_seeded, e.pseudonym.lower()),
        )
        return ordered[:limit]


def change_mask(
    identity: SeederIdentity,
    new_pseudonym: str,
    notary: TrustNotary,
    leaderboard: PseudonymLeaderboard | None = None,
    sig_alg: str | None = None,
    quantize_step: int = TRUST_QUANTIZATION_STEP,
    delay_seconds: int = 0,
    now: int | None = None,
) -> tuple[SeederIdentity, MaskRotationCertificate]:
    """Rotate to a brand-new untraceable pseudonym & keypair while preserving quantized trust score.

    1. Derives one-time `spent_nullifier` from `(master_secret, old_epoch)`.
    2. Generates a fresh unrelated signing keypair and new `mask_id`.
    3. Resets local seeding chunk/byte history counters to zero.
    4. Issues a signed `MaskRotationCertificate` carrying only the quantized
       trust score and `spent_nullifier` (zero reference to old mask/pseudonym).
    5. Optionally retires the old mask entry from `leaderboard` and activates
       the new mask immediately if `delay_seconds == 0`.
    """
    clean_name = new_pseudonym.strip()
    if not clean_name or len(clean_name) > 48:
        raise ValueError("New pseudonym must be 1 to 48 characters.")
    if clean_name.lower() == identity.pseudonym.lower():
        raise ValueError("New pseudonym must differ from the compromised pseudonym.")

    old_mask_id = identity.mask_id
    spent_nullifier = identity.current_nullifier
    target_alg = sig_alg or identity.keypair.sig_alg
    fresh_kp = KeyPair.generate(sig_alg=target_alg)
    new_mask_id = f"mask_{secrets.token_hex(8)}"

    # Pull latest trust score from leaderboard if available
    earned_score = identity.trust_score
    if leaderboard is not None:
        existing = leaderboard.get_entry(old_mask_id)
        if existing is not None:
            earned_score = max(earned_score, existing.trust_score)

    cert = notary.issue_rotation_certificate(
        new_mask_id=new_mask_id,
        new_pseudonym=clean_name,
        new_public_key_b64=fresh_kp.public_key_b64,
        new_sig_alg=fresh_kp.sig_alg,
        earned_trust_score=earned_score,
        spent_nullifier=spent_nullifier,
        quantize_step=quantize_step,
        delay_seconds=delay_seconds,
        now=now,
    )

    rotated = SeederIdentity(
        master_secret_hex=identity.master_secret_hex,
        epoch=identity.epoch + 1,
        mask_id=new_mask_id,
        pseudonym=clean_name,
        keypair=fresh_kp,
        trust_score=cert.quantized_trust_score,
        verified_chunks_seeded=0,
        verified_bytes_seeded=0,
        history_reset_count=identity.history_reset_count + 1,
    )

    if leaderboard is not None:
        leaderboard.retire_mask(old_mask_id)
        if delay_seconds == 0:
            leaderboard.apply_mask_rotation(
                cert,
                trusted_notaries={notary.notary_id: notary.keypair.public_key_b64},
                now=now,
            )

    return rotated, cert
