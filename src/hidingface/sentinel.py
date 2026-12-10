"""Zero-PII Anti-Spy Bot Sentinel for Hiding Face P2P Nodes.

Detects, rate-limits, challenges, and bans surveillance crawlers, existence-oracle
probers, metadata harvesters, and credential-stuffing bots WITHOUT storing client
IP addresses on disk and WITHOUT blocking legitimate human users:

1. Ephemeral In-Memory Bucketing: client network sources are hashed in RAM ONLY
   with a per-process rotating CSPRNG salt (`sha3_256(salt || source)[:16]`).
   Raw IP addresses are never logged, never saved to disk, and unrecoverable
   after salt rotation or restart.
2. Zero-False-Positive Honeypot Traps: requests to non-protocol crawler paths
   (`/admin`, `/.env`, `/metrics`, `/v1/users`, `/v1/logs`, `/debug`) trigger
   an immediate ban because real Hiding Face clients never touch them.
3. Behavioral Spying Detection:
   - Existence-oracle probing (404 flooding on `/v1/manifests/*` or `/v1/chunks/*`)
   - Swarm/PEX harvesting (excessive `/v1/peers` + `/v1/models` scrape bursts)
   - Attestation / payment credential stuffing (repeated invalid proofs)
4. Lightweight Adaptive Proof-of-Work Challenge (`verify_pow_solution`):
   borderline suspicious non-seeder scrapers receive a tiny SHA-256 hashcash
   challenge (~10ms on a human laptop, costly at botnet scale) before hard ban.
5. Legitimate User & Verified Seeder Safe-Pass: normal pull/inference patterns
   and verified seeder masks stay at anomaly score 0 and are never disrupted.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

HONEYPOT_TRAP_PATHS: frozenset[str] = frozenset(
    {
        "/admin",
        "/wp-login.php",
        "/.env",
        "/.git/config",
        "/metrics",
        "/debug",
        "/v1/users",
        "/v1/logs",
        "/v1/receipts",
        "/v1/identities",
        "/v1/ip-log",
    }
)


@dataclass(frozen=True)
class SentinelVerdict:
    allowed: bool
    status_code: int = 200
    error_code: str = ""
    reason: str = ""
    pow_challenge: str = ""
    pow_difficulty_bits: int = 0


def solve_pow_challenge(challenge: str, difficulty_bits: int = 16) -> str:
    """Solve a lightweight SHA-256 hashcash PoW challenge (returns hex nonce)."""
    prefix_bytes = challenge.encode("utf-8") + b":"
    shift = 256 - difficulty_bits
    nonce = 0
    while True:
        cand = f"{nonce:x}"
        digest_int = int.from_bytes(hashlib.sha256(prefix_bytes + cand.encode("ascii")).digest(), "big")
        if (digest_int >> shift) == 0:
            return cand
        nonce += 1


def verify_pow_solution(challenge: str, nonce: str, difficulty_bits: int = 16) -> bool:
    if not challenge or not nonce or len(nonce) > 64:
        return False
    shift = 256 - difficulty_bits
    digest_int = int.from_bytes(
        hashlib.sha256(challenge.encode("utf-8") + b":" + nonce.encode("ascii")).digest(),
        "big",
    )
    return (digest_int >> shift) == 0


class AntiSpySentinel:
    """In-memory, zero-PII behavioral firewall against spying and scraping bots."""

    def __init__(
        self,
        window_seconds: int = 60,
        max_scrapes_per_window: int = 25,
        max_not_found_probes_per_window: int = 10,
        max_auth_failures_per_window: int = 5,
        ban_duration_seconds: int = 900,
        pow_difficulty_bits: int = 14,
        salt_rotation_seconds: int = 86400,
    ) -> None:
        self.window_seconds = window_seconds
        self.max_scrapes_per_window = max_scrapes_per_window
        self.max_not_found_probes_per_window = max_not_found_probes_per_window
        self.max_auth_failures_per_window = max_auth_failures_per_window
        self.ban_duration_seconds = ban_duration_seconds
        self.pow_difficulty_bits = pow_difficulty_bits
        self.salt_rotation_seconds = salt_rotation_seconds

        self._lock = threading.Lock()
        self._salt = secrets.token_bytes(32)
        self._salt_created_at = int(time.time())
        self._bans: dict[str, int] = {}  # ephemeral_bucket -> ban_until_ts
        self._scrapes: dict[str, deque[int]] = {}
        self._probes_404: dict[str, deque[int]] = {}
        self._auth_fails: dict[str, deque[int]] = {}
        self._active_challenges: dict[str, str] = {}
        self._chunk_draws_unverified: dict[str, int] = {}
        self.stats = {
            "honeypot_bans": 0,
            "oracle_probe_bans": 0,
            "scrape_bans": 0,
            "auth_stuffing_bans": 0,
            "pow_challenges_issued": 0,
            "pow_challenges_passed": 0,
            "blocked_requests": 0,
        }

    def _maybe_rotate_salt(self, now: int) -> None:
        if now - self._salt_created_at >= self.salt_rotation_seconds:
            self._salt = secrets.token_bytes(32)
            self._salt_created_at = now
            self._bans.clear()
            self._scrapes.clear()
            self._probes_404.clear()
            self._auth_fails.clear()
            self._active_challenges.clear()
            self._chunk_draws_unverified.clear()

    def bucket_for(self, client_source: str, now: int | None = None) -> str:
        """Compute non-reversible ephemeral bucket ID in RAM (zero raw IP persistence)."""
        ts = int(time.time()) if now is None else int(now)
        with self._lock:
            self._maybe_rotate_salt(ts)
            return hashlib.sha3_256(self._salt + client_source.encode("utf-8")).hexdigest()[:16]

    def _prune(self, dq: deque[int], now: int) -> None:
        cutoff = now - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()

    def ban_bucket(self, bucket: str, duration_seconds: int | None = None, now: int | None = None) -> None:
        ts = int(time.time()) if now is None else int(now)
        dur = self.ban_duration_seconds if duration_seconds is None else duration_seconds
        with self._lock:
            self._bans[bucket] = ts + max(1, dur)

    def unban_bucket(self, bucket: str) -> bool:
        with self._lock:
            return self._bans.pop(bucket, None) is not None

    def is_banned(self, bucket: str, now: int | None = None) -> bool:
        ts = int(time.time()) if now is None else int(now)
        with self._lock:
            until = self._bans.get(bucket)
            if until is None:
                return False
            if ts >= until:
                self._bans.pop(bucket, None)
                return False
            return True

    def inspect_request(
        self,
        client_source: str,
        path: str,
        pow_solution: str = "",
        is_verified_seeder: bool = False,
        now: int | None = None,
    ) -> SentinelVerdict:
        """Inspect an incoming request before routing; blocks spy bots cleanly."""
        ts = int(time.time()) if now is None else int(now)
        bucket = self.bucket_for(client_source, now=ts)

        with self._lock:
            until = self._bans.get(bucket)
            if until is not None and ts < until:
                self.stats["blocked_requests"] += 1
                return SentinelVerdict(
                    allowed=False,
                    status_code=403,
                    error_code="SPY_BOT_BLOCKED",
                    reason="Automated probing or spying behavior detected; ephemeral peer bucket temporarily banned.",
                )
            if until is not None and ts >= until:
                self._bans.pop(bucket, None)

            # 1. Zero-false-positive honeypot trap check
            norm_path = path.lower().rstrip("/") or "/"
            if norm_path in HONEYPOT_TRAP_PATHS:
                self._bans[bucket] = ts + self.ban_duration_seconds
                self.stats["honeypot_bans"] += 1
                self.stats["blocked_requests"] += 1
                return SentinelVerdict(
                    allowed=False,
                    status_code=403,
                    error_code="SPY_BOT_BLOCKED",
                    reason="Access to non-protocol honeypot endpoint detected; peer banned.",
                )

            # 2. Metadata / PEX scrape flood detection (relaxed for verified seeders)
            if norm_path in ("/v1/peers", "/v1/models", "/v1/inference/models", "/v1/health"):
                dq = self._scrapes.setdefault(bucket, deque())
                self._prune(dq, ts)
                dq.append(ts)
                limit = self.max_scrapes_per_window * (4 if is_verified_seeder else 1)
                if len(dq) > limit * 2:
                    self._bans[bucket] = ts + self.ban_duration_seconds
                    self.stats["scrape_bans"] += 1
                    self.stats["blocked_requests"] += 1
                    return SentinelVerdict(
                        allowed=False,
                        status_code=403,
                        error_code="SPY_BOT_BLOCKED",
                        reason="Excessive swarm metadata/PEX harvesting detected; peer banned.",
                    )
                if len(dq) > limit:
                    challenge = self._active_challenges.get(bucket)
                    if challenge and verify_pow_solution(challenge, pow_solution, self.pow_difficulty_bits):
                        self._active_challenges.pop(bucket, None)
                        dq.clear()
                        self.stats["pow_challenges_passed"] += 1
                        return SentinelVerdict(allowed=True)
                    if not challenge:
                        challenge = f"hfpow:{secrets.token_hex(12)}"
                        self._active_challenges[bucket] = challenge
                        self.stats["pow_challenges_issued"] += 1
                    return SentinelVerdict(
                        allowed=False,
                        status_code=429,
                        error_code="POW_CHALLENGE_REQUIRED",
                        reason="Unusual discovery rate; solve lightweight PoW challenge to continue.",
                        pow_challenge=challenge,
                        pow_difficulty_bits=self.pow_difficulty_bits,
                    )

        return SentinelVerdict(allowed=True)

    def record_not_found_probe(self, client_source: str, now: int | None = None) -> bool:
        """Record a 404 miss on manifests/chunks; returns True if bucket was banned for oracle probing."""
        ts = int(time.time()) if now is None else int(now)
        bucket = self.bucket_for(client_source, now=ts)
        with self._lock:
            dq = self._probes_404.setdefault(bucket, deque())
            self._prune(dq, ts)
            dq.append(ts)
            if len(dq) >= self.max_not_found_probes_per_window:
                self._bans[bucket] = ts + self.ban_duration_seconds
                self.stats["oracle_probe_bans"] += 1
                return True
            return False

    def record_auth_failure(self, client_source: str, now: int | None = None) -> bool:
        """Record an invalid attestation or payment proof; returns True if bucket was banned."""
        ts = int(time.time()) if now is None else int(now)
        bucket = self.bucket_for(client_source, now=ts)
        with self._lock:
            dq = self._auth_fails.setdefault(bucket, deque())
            self._prune(dq, ts)
            dq.append(ts)
            if len(dq) >= self.max_auth_failures_per_window:
                self._bans[bucket] = ts + self.ban_duration_seconds
                self.stats["auth_stuffing_bans"] += 1
                return True
            return False

    def check_anti_leech(
        self,
        client_source: str,
        free_bootstrap_chunks: int,
        is_verified_seeder: bool,
    ) -> bool:
        """Return True if request is allowed under anti-leech policy, False if throttled."""
        if is_verified_seeder:
            return True
        bucket = self.bucket_for(client_source)
        with self._lock:
            drawn = self._chunk_draws_unverified.get(bucket, 0)
            if drawn >= free_bootstrap_chunks:
                return False
            self._chunk_draws_unverified[bucket] = drawn + 1
            return True

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_ephemeral_bans": len(self._bans),
                "stats": dict(self.stats),
                "zero_ip_persistence": True,
            }
