"""Decentralized Cryptographically Signed Peer & Service Gossip Mesh.

Eliminates every centralized tracker, directory, or hardcoded peer list:
1. Every peer signs its own `SignedPeerAnnouncement` (Ed25519 or Hybrid NIST
   FIPS 204 `ed25519+ml-dsa-65`) advertising its URL (including `.onion`),
   supported roles (`models`, `ci_verify`, `vcs`, `swarm_relay`, `inference`),
   Hybrid PQ KEM key (`x25519+ml-kem-768`), monotonic `seq`, and `ttl_seconds`.
2. Peers exchange and merge signed announcements over `GET/POST /v1/gossip/peers`
   (optionally routed over Tor/I2P SOCKS5h).
3. Tampered, expired, SSRF-invalid, or replayed (older `seq`) records are
   rejected fail-closed.
4. Any node can bootstrap from 1 surviving peer and automatically discover
   independent private CI verifiers, P2P VCS mirrors, blind swarm relays, and
   inference providers across multiple hops.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hidingface._io import atomic_write_text, file_lock
from hidingface.ci_mesh import _http_request
from hidingface.crypto import (
    DEFAULT_SIG_ALG,
    KeyPair,
    UnsupportedAlgorithmError,
    sha256_hex,
    sign_payload,
    verify_payload,
)
from hidingface.security import SecurityError, validate_peer_url

ALLOWED_GOSSIP_SERVICES = frozenset({"models", "ci_verify", "vcs", "swarm_relay", "inference"})
MAX_GOSSIP_TABLE_SIZE = 1024
MAX_GOSSIP_TTL_SECONDS = 7 * 86400


class GossipError(ValueError):
    """Raised fail-closed when a signed peer announcement is invalid, expired, or forged."""


@dataclass(frozen=True)
class SignedPeerAnnouncement:
    """Self-certified, monotonic peer & capability record exchanged over P2P gossip."""

    peer_id: str
    endpoint_url: str
    services: tuple[str, ...]
    seq: int
    timestamp: int
    ttl_seconds: int
    public_key_b64: str
    sig_alg: str = DEFAULT_SIG_ALG
    kem_public_key_b64: str = ""
    kem_alg: str = ""
    signature: str = ""

    def signable_payload(self) -> dict[str, Any]:
        p: dict[str, Any] = {
            "peer_id": self.peer_id,
            "endpoint_url": self.endpoint_url,
            "services": list(self.services),
            "seq": self.seq,
            "timestamp": self.timestamp,
            "ttl_seconds": self.ttl_seconds,
            "public_key_b64": self.public_key_b64,
            "sig_alg": self.sig_alg,
        }
        if self.kem_public_key_b64:
            p["kem_public_key_b64"] = self.kem_public_key_b64
            p["kem_alg"] = self.kem_alg
        return p

    def to_dict(self) -> dict[str, Any]:
        out = self.signable_payload()
        out["signature"] = self.signature
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignedPeerAnnouncement:
        return cls(
            peer_id=str(data["peer_id"]).strip().lower(),
            endpoint_url=str(data["endpoint_url"]).strip(),
            services=tuple(sorted({str(s).strip().lower() for s in data.get("services", ())})),
            seq=int(data["seq"]),
            timestamp=int(data["timestamp"]),
            ttl_seconds=int(data.get("ttl_seconds", 3600)),
            public_key_b64=str(data["public_key_b64"]).strip(),
            sig_alg=str(data.get("sig_alg", DEFAULT_SIG_ALG)).strip().lower(),
            kem_public_key_b64=str(data.get("kem_public_key_b64", "")).strip(),
            kem_alg=str(data.get("kem_alg", "")).strip().lower(),
            signature=str(data.get("signature", "")).strip(),
        )


def sign_peer_announcement(
    endpoint_url: str,
    services: tuple[str, ...],
    keypair: KeyPair,
    seq: int = 1,
    ttl_seconds: int = 3600,
    kem_public_key_b64: str = "",
    kem_alg: str = "",
    now: int | None = None,
) -> SignedPeerAnnouncement:
    clean_url = validate_peer_url(endpoint_url)
    clean_services = tuple(sorted({s.strip().lower() for s in services}))
    bad = set(clean_services) - ALLOWED_GOSSIP_SERVICES
    if not clean_services or bad:
        raise GossipError(f"Unsupported gossip services: {sorted(bad)}.")
    if seq < 1:
        raise GossipError("seq must be >= 1.")
    if ttl_seconds < 30 or ttl_seconds > MAX_GOSSIP_TTL_SECONDS:
        raise GossipError(f"ttl_seconds must be between 30 and {MAX_GOSSIP_TTL_SECONDS}.")

    ts = int(time.time()) if now is None else int(now)
    unsigned = SignedPeerAnnouncement(
        peer_id=keypair.fingerprint,
        endpoint_url=clean_url,
        services=clean_services,
        seq=seq,
        timestamp=ts,
        ttl_seconds=ttl_seconds,
        public_key_b64=keypair.public_key_b64,
        sig_alg=keypair.sig_alg,
        kem_public_key_b64=kem_public_key_b64,
        kem_alg=kem_alg,
        signature="",
    )
    sig = sign_payload(unsigned.signable_payload(), keypair.private_key_b64, sig_alg=keypair.sig_alg)
    return SignedPeerAnnouncement(
        peer_id=unsigned.peer_id,
        endpoint_url=unsigned.endpoint_url,
        services=unsigned.services,
        seq=unsigned.seq,
        timestamp=unsigned.timestamp,
        ttl_seconds=unsigned.ttl_seconds,
        public_key_b64=unsigned.public_key_b64,
        sig_alg=unsigned.sig_alg,
        kem_public_key_b64=unsigned.kem_public_key_b64,
        kem_alg=unsigned.kem_alg,
        signature=sig,
    )


def verify_peer_announcement(ann: SignedPeerAnnouncement, now: int | None = None) -> None:
    """Fail-closed verification of URL safety, fingerprint binding, TTL, and PQ/Ed25519 signature."""
    try:
        validate_peer_url(ann.endpoint_url)
    except SecurityError as exc:
        raise GossipError(str(exc)) from exc

    if not ann.services or (set(ann.services) - ALLOWED_GOSSIP_SERVICES):
        raise GossipError("Announcement contains invalid or empty services.")
    if ann.seq < 1:
        raise GossipError("Announcement seq must be >= 1.")
    if ann.ttl_seconds < 30 or ann.ttl_seconds > MAX_GOSSIP_TTL_SECONDS:
        raise GossipError("Announcement ttl_seconds out of bounds.")

    try:
        expected_fp = sha256_hex(base64.b64decode(ann.public_key_b64))[:16]
    except Exception as exc:
        raise GossipError("Announcement public_key_b64 is not valid base64.") from exc
    if ann.peer_id != expected_fp:
        raise GossipError("Announcement peer_id does not match public_key_b64 fingerprint.")

    ts_now = int(time.time()) if now is None else int(now)
    if ann.timestamp > ts_now + 300:
        raise GossipError("Announcement timestamp is too far in the future.")
    if ann.timestamp + ann.ttl_seconds < ts_now:
        raise GossipError("Announcement TTL has expired.")

    try:
        ok = verify_payload(ann.signable_payload(), ann.signature, ann.public_key_b64, sig_alg=ann.sig_alg)
    except UnsupportedAlgorithmError as exc:
        raise GossipError(str(exc)) from exc
    if not ok:
        raise GossipError(f"Announcement signature verification failed for peer '{ann.peer_id}'.")


class PeerGossipTable:
    """Durable, cryptographically verified, bounded peer-and-service gossip directory."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._peers: dict[str, SignedPeerAnnouncement] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        loaded: dict[str, SignedPeerAnnouncement] = {}
        for raw in data.get("peers", []):
            try:
                ann = SignedPeerAnnouncement.from_dict(raw)
                loaded[ann.peer_id] = ann
            except Exception:
                continue
        self._peers = loaded

    def _save(self) -> None:
        items = sorted(self._peers.values(), key=lambda p: (p.peer_id, p.seq))
        atomic_write_text(
            self.path,
            json.dumps({"peers": [p.to_dict() for p in items]}, indent=2, sort_keys=True) + "\n",
        )

    def merge(self, announcements: list[SignedPeerAnnouncement], now: int | None = None) -> int:
        """Verify and merge incoming signed peer records; rejects forged, expired, and stale-seq records."""
        ts_now = int(time.time()) if now is None else int(now)
        accepted = 0
        with file_lock(self.path):
            self._load()
            # Prune expired entries first
            self._peers = {
                pid: p for pid, p in self._peers.items() if p.timestamp + p.ttl_seconds >= ts_now
            }
            for ann in announcements:
                try:
                    verify_peer_announcement(ann, now=ts_now)
                except GossipError:
                    continue
                existing = self._peers.get(ann.peer_id)
                if existing is not None and ann.seq <= existing.seq:
                    continue
                if existing is None and len(self._peers) >= MAX_GOSSIP_TABLE_SIZE:
                    oldest_pid = min(self._peers, key=lambda k: self._peers[k].timestamp)
                    self._peers.pop(oldest_pid, None)
                self._peers[ann.peer_id] = ann
                accepted += 1
            if accepted > 0:
                self._save()
        return accepted

    def discover(self, service: str | None = None, now: int | None = None) -> list[SignedPeerAnnouncement]:
        """Return all live, cryptographically verified peers (optionally filtered by service role)."""
        ts_now = int(time.time()) if now is None else int(now)
        self._load()
        target = service.strip().lower() if service else None
        out: list[SignedPeerAnnouncement] = []
        for ann in self._peers.values():
            if ann.timestamp + ann.ttl_seconds < ts_now:
                continue
            if target is not None and target not in ann.services:
                continue
            out.append(ann)
        out.sort(key=lambda p: (-p.timestamp, p.peer_id))
        return out


async def gossip_sync_round(
    table: PeerGossipTable,
    seed_urls: list[str],
    own_announcement: SignedPeerAnnouncement | None = None,
    max_hops: int = 2,
    proxy_url: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Perform multi-hop decentralized gossip discovery starting from any 1+ surviving peers."""
    if own_announcement is not None:
        table.merge([own_announcement])

    visited: set[str] = set()
    frontier: list[str] = []
    for u in seed_urls:
        try:
            clean = validate_peer_url(u)
            if clean not in frontier:
                frontier.append(clean)
        except SecurityError:
            continue

    total_merged = 0
    peers_queried = 0

    for _hop in range(max(1, min(4, max_hops))):
        batch = [u for u in frontier if u not in visited]
        if not batch:
            break
        for u in batch:
            visited.add(u)

        async def _sync_one(peer_url: str) -> list[SignedPeerAnnouncement]:
            found: list[SignedPeerAnnouncement] = []
            if own_announcement is not None:
                try:
                    await _http_request(
                        "POST",
                        peer_url,
                        "/v1/gossip/peers",
                        body=json.dumps({"peers": [own_announcement.to_dict()]}).encode("utf-8"),
                        proxy_url=proxy_url,
                        timeout=timeout,
                    )
                except Exception:
                    pass
            try:
                st, _, body = await _http_request(
                    "GET", peer_url, "/v1/gossip/peers", proxy_url=proxy_url, timeout=timeout
                )
                if st == 200:
                    data = json.loads(body.decode("utf-8"))
                    for raw in data.get("peers", []):
                        try:
                            found.append(SignedPeerAnnouncement.from_dict(raw))
                        except Exception:
                            continue
            except Exception:
                pass
            return found

        results = await asyncio.gather(*(_sync_one(u) for u in batch))
        peers_queried += len(batch)
        next_frontier: list[str] = []
        for anns in results:
            if anns:
                total_merged += table.merge(anns)
                for a in anns:
                    if a.endpoint_url not in visited and a.endpoint_url not in next_frontier:
                        next_frontier.append(a.endpoint_url)
        frontier = next_frontier

    live = table.discover()
    return {
        "peers_queried": peers_queried,
        "new_records_merged": total_merged,
        "live_peers_known": len(live),
        "endpoints": [p.endpoint_url for p in live],
    }
