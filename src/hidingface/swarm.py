"""Decentralized Peer-to-Peer (P2P) swarm transport for Hiding Face.

Features:
- Content-addressed chunk serving over async HTTP/1.1 with wire-level TRACE Act
  compliance gating (403 on covered models without a valid zero-PII CAT).
- Multi-peer parallel chunk downloading with per-chunk SHA-256 verification,
  automatic quarantine of corrupt/malicious peers, and transparent failover.
- Decentralized Peer Exchange (PEX) via `/v1/peers` plus optional UDP LAN
  discovery so nodes find peers without any central server.
- Built-in RFC 1928 SOCKS5h client (`socks5h://127.0.0.1:9050`) for Tor/proxy
  routing with remote DNS resolution and zero third-party dependencies.
- Zero PII or IP-to-identity logging in compliance receipts.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import socket
import ssl
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from hidingface._io import decode_chunked_body
from hidingface.arsi import ArsiTaskBoard
from hidingface.attestation import (
    AttestationError,
    ReceiptLedger,
    RevocationList,
    TrustedIssuerRegistry,
    decode_token_header,
    encode_token_header,
    verify_attestation_token,
)
from hidingface.catalog import ModelTrustRegistry, auto_group_manifests
from hidingface.ci_mesh import CIMeshError, CINodePausedError, PrivateCIVerifier
from hidingface.compute import ComputeMeshRegistry, OperatorSchedulePolicy
from hidingface.crypto import (
    post_quantum_native_available,
    supported_hash_algorithms,
    supported_signature_algorithms,
)
from hidingface.e2ee import EncryptionError, pq_kem_native_available, supported_kem_algorithms
from hidingface.gossip import PeerGossipTable, SignedPeerAnnouncement
from hidingface.policy import PolicyRulepack, evaluate_manifest
from hidingface.reputation import (
    PseudonymLeaderboard,
    ReputationError,
    SeederIdentity,
    create_seeder_mask_proof,
    decode_seeder_proof_header,
    encode_seeder_proof_header,
    verify_seeder_mask_proof,
)
from hidingface.security import (
    SecurityError,
    validate_digest_hex,
    validate_peer_url,
    validate_sha256,
)
from hidingface.sentinel import AntiSpySentinel
from hidingface.store import ModelStore
from hidingface.swarms import SwarmCoordinator
from hidingface.vcs import HidingFaceVCS
from hidingface.types import (
    PROTOCOL_VERSION,
    SUPPORTED_SCHEMA_MAJOR,
    ComplianceAttestationToken,
    ComplianceTier,
    ModelManifest,
    TransferAction,
)

MAX_HTTP_HEADER_BYTES = 32 * 1024
MAX_HTTP_BODY_BYTES = 68 * 1024 * 1024
LAN_DISCOVERY_PORT = 44775
LAN_DISCOVERY_MAGIC = b"HIDINGFACE_PEX_V1"


class SwarmError(RuntimeError):
    """Raised when P2P transfer or peer compliance handshake fails."""


class ComplianceDeniedError(SwarmError):
    """Raised when a peer denies a transfer due to missing/invalid compliance attestation."""


@dataclass
class PullReport:
    model_id: str
    merkle_root: str
    output_dir: Path
    total_chunks: int
    downloaded_chunks: int
    cached_chunks: int
    peers_used: list[str] = field(default_factory=list)
    quarantined_peers: list[str] = field(default_factory=list)
    tier: ComplianceTier = ComplianceTier.OPEN


async def _open_connection_with_optional_socks5(
    host: str,
    port: int,
    use_tls: bool = False,
    proxy_url: str | None = None,
    timeout: float = 15.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open TCP/TLS stream directly or via RFC 1928 SOCKS5h (remote DNS, Tor-ready)."""
    ssl_ctx = ssl.create_default_context() if use_tls else None
    if ssl_ctx is not None:
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if not proxy_url:
        return await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx, server_hostname=host if use_tls else None),
            timeout=timeout,
        )

    parsed = urlparse(proxy_url)
    if parsed.scheme not in ("socks5", "socks5h"):
        raise SecurityError(f"Unsupported proxy scheme '{parsed.scheme}'; expected socks5h://host:port.")
    if not parsed.hostname or not parsed.port:
        raise SecurityError(f"Invalid SOCKS5 proxy URL '{proxy_url}'.")

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(parsed.hostname, parsed.port), timeout=timeout
    )
    try:
        # SOCKS5 greeting: version 5, 1 auth method (0x00 = no auth)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if resp != b"\x05\x00":
            raise SwarmError(f"SOCKS5 proxy rejected no-auth handshake: {resp!r}")

        host_bytes = host.encode("utf-8")
        if len(host_bytes) > 255:
            raise SecurityError("Target hostname exceeds SOCKS5 255-byte limit.")
        # CONNECT with ATYP=0x03 (domain name resolved remotely by proxy/Tor)
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", port)
        writer.write(req)
        await writer.drain()

        reply_head = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        if reply_head[0] != 5 or reply_head[1] != 0:
            raise SwarmError(f"SOCKS5 CONNECT failed with reply code {reply_head[1]}.")
        atyp = reply_head[3]
        if atyp == 1:  # IPv4
            await asyncio.wait_for(reader.readexactly(6), timeout=timeout)
        elif atyp == 3:  # Domain
            ln = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
            await asyncio.wait_for(reader.readexactly(ln + 2), timeout=timeout)
        elif atyp == 4:  # IPv6
            await asyncio.wait_for(reader.readexactly(18), timeout=timeout)
        else:
            raise SwarmError(f"SOCKS5 proxy returned unknown address type {atyp}.")
        if use_tls and ssl_ctx is not None:
            await asyncio.wait_for(
                writer.start_tls(ssl_ctx, server_hostname=host),
                timeout=timeout,
            )
        return reader, writer
    except Exception:
        writer.close()
        await writer.wait_closed()
        raise


async def _http_get(
    peer_url: str,
    path: str,
    headers: dict[str, str] | None = None,
    proxy_url: str | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], bytes]:
    clean_base = validate_peer_url(peer_url)
    parsed = urlparse(clean_base)
    use_tls = parsed.scheme == "https"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if use_tls else 80)
    full_path = f"{parsed.path}{path}"

    reader, writer = await _open_connection_with_optional_socks5(
        host, port, use_tls=use_tls, proxy_url=proxy_url, timeout=timeout
    )
    try:
        req_headers = {
            "Host": parsed.netloc,
            "Connection": "close",
            "User-Agent": "HidingFace/1",
        }
        if headers:
            req_headers.update(headers)
        lines = [f"GET {full_path} HTTP/1.1"] + [f"{k}: {v}" for k, v in req_headers.items()] + ["", ""]
        writer.write("\r\n".join(lines).encode("ascii"))
        await writer.drain()

        raw_headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        if len(raw_headers) > MAX_HTTP_HEADER_BYTES:
            raise SwarmError("Peer response headers exceeded safety limit.")
        header_lines = raw_headers[:-4].decode("iso-8859-1").split("\r\n")
        status_parts = header_lines[0].split(" ", 2)
        if len(status_parts) < 2:
            raise SwarmError("Malformed HTTP status line from peer.")
        status_code = int(status_parts[1])
        resp_headers: dict[str, str] = {}
        for line in header_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()

        content_len = resp_headers.get("content-length")
        if content_len is not None:
            length = int(content_len)
            if length > MAX_HTTP_BODY_BYTES:
                raise SwarmError("Peer response body exceeds safety cap.")
            body = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
        else:
            raw_body = await asyncio.wait_for(reader.read(MAX_HTTP_BODY_BYTES + 1), timeout=timeout)
            if len(raw_body) > MAX_HTTP_BODY_BYTES:
                raise SwarmError("Peer response body exceeds safety cap.")
            if "chunked" in resp_headers.get("transfer-encoding", "").lower():
                body = decode_chunked_body(raw_body, MAX_HTTP_BODY_BYTES)
            else:
                body = raw_body
        return status_code, resp_headers, body
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


class SwarmNode:
    """Async decentralized P2P node serving content-addressed chunks and manifests."""

    def __init__(
        self,
        store: ModelStore,
        policy: PolicyRulepack,
        trusted_issuers: TrustedIssuerRegistry | None = None,
        ledger: ReceiptLedger | None = None,
        revocations: RevocationList | None = None,
        leaderboard: PseudonymLeaderboard | None = None,
        sentinel: AntiSpySentinel | None = None,
        ci_verifier: PrivateCIVerifier | None = None,
        enforce_anti_leech: bool = False,
        free_bootstrap_chunks: int = 8,
        min_seeder_trust: int = 5,
        known_peers: list[str] | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        advertise_url: str | None = None,
        corrupt_chunk_sha: str | None = None,  # test-only fault injection hook
    ) -> None:
        self.store = store
        self.policy = policy
        self.trusted_issuers = trusted_issuers or TrustedIssuerRegistry()
        self.ledger = ledger or ReceiptLedger(store.state_dir / "receipts.jsonl")
        self.revocations = (
            revocations
            if revocations is not None
            else RevocationList.load(store.state_dir / "revocations.json")
        )
        self.leaderboard = leaderboard or PseudonymLeaderboard(store.state_dir / "leaderboard.json")
        self.sentinel = sentinel or AntiSpySentinel()
        self.ci_verifier = ci_verifier
        self.gossip_table = PeerGossipTable(store.state_dir / "gossip_peers.json")
        self._blind_swarm_relay: dict[str, list[dict[str, Any]]] = {}
        self.enforce_anti_leech = enforce_anti_leech
        self.free_bootstrap_chunks = max(0, int(free_bootstrap_chunks))
        self.min_seeder_trust = max(0, int(min_seeder_trust))
        self.host = host
        self.port = port
        self._advertise_url = advertise_url
        self._corrupt_chunk_sha = corrupt_chunk_sha
        self._known_peers: set[str] = {validate_peer_url(p) for p in (known_peers or [])}
        self._server: asyncio.AbstractServer | None = None
        self.stats = {
            "chunks_served": 0,
            "manifests_served": 0,
            "compliance_denials": 0,
            "attested_transfers": 0,
            "leech_throttles": 0,
            "spy_blocks": 0,
        }

    @property
    def url(self) -> str:
        if self._advertise_url:
            return self._advertise_url
        return f"http://{self.host}:{self.port}"

    def add_peer(self, peer_url: str) -> None:
        cleaned = validate_peer_url(peer_url)
        if cleaned != self.url:
            self._known_peers.add(cleaned)

    async def start(self) -> str:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sockets = self._server.sockets
        if sockets:
            self.port = sockets[0].getsockname()[1]
        return self.url

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes,
        content_type: str = "application/json",
    ) -> None:
        headers = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "X-HidingFace-Protocol: 1\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        writer.write(headers + body)
        await writer.drain()

    async def _send_json(self, writer: asyncio.StreamWriter, status: int, reason: str, obj: Any) -> None:
        body = json.dumps(obj, sort_keys=True).encode("utf-8")
        await self._send_response(writer, status, reason, body, content_type="application/json")

    def _find_manifest_containing_chunk(self, merkle_root: str, chunk_sha: str) -> ModelManifest | None:
        try:
            manifest = self.store.get_manifest(merkle_root)
        except FileNotFoundError:
            return None
        for entry in manifest.files:
            for c in entry.chunks:
                if c.sha256 == chunk_sha:
                    return manifest
        return None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            if len(raw) > MAX_HTTP_HEADER_BYTES:
                await self._send_json(writer, 431, "Headers Too Large", {"error": "HEADERS_TOO_LARGE"})
                return
            lines = raw[:-4].decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) < 2:
                await self._send_json(writer, 400, "Bad Request", {"error": "MALFORMED_REQUEST"})
                return
            method, path = parts[0].upper(), parts[1].split("?", 1)[0]
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if method not in ("GET", "POST"):
                await self._send_json(writer, 405, "Method Not Allowed", {"error": "METHOD_NOT_ALLOWED"})
                return

            req_body = b""
            if method == "POST":
                cl_str = headers.get("content-length", "").strip()
                if not cl_str.isdigit():
                    await self._send_json(writer, 411, "Length Required", {"error": "LENGTH_REQUIRED"})
                    return
                content_len = int(cl_str)
                if content_len > MAX_HTTP_BODY_BYTES:
                    await self._send_json(writer, 413, "Payload Too Large", {"error": "PAYLOAD_TOO_LARGE"})
                    return
                if content_len > 0:
                    req_body = await asyncio.wait_for(reader.readexactly(content_len), timeout=15.0)

            # Ephemeral RAM-only source bucket for anti-spy & anti-leech (raw IP never persisted)
            peername = writer.get_extra_info("peername")
            client_source = str(peername[0]) if isinstance(peername, tuple) and peername else "unknown"

            verified_seeder_mask: str | None = None
            raw_seeder_hdr = headers.get("x-hidingface-seeder-proof", "").strip()
            if raw_seeder_hdr:
                try:
                    sp = decode_seeder_proof_header(raw_seeder_hdr)
                    entry = self.leaderboard.get_entry(sp.mask_id)
                    if entry is not None and entry.trust_score >= self.min_seeder_trust:
                        verify_seeder_mask_proof(sp, entry.public_key_b64)
                        verified_seeder_mask = sp.mask_id
                except ReputationError:
                    self.sentinel.record_auth_failure(client_source)

            verdict = self.sentinel.inspect_request(
                client_source=client_source,
                path=path,
                pow_solution=headers.get("x-hidingface-pow-solution", "").strip(),
                is_verified_seeder=(verified_seeder_mask is not None),
            )
            if not verdict.allowed:
                self.stats["spy_blocks"] += 1
                payload: dict[str, Any] = {"error": verdict.error_code, "detail": verdict.reason}
                if verdict.pow_challenge:
                    payload["pow_challenge"] = verdict.pow_challenge
                    payload["pow_difficulty_bits"] = verdict.pow_difficulty_bits
                reason_phrase = "Too Many Requests" if verdict.status_code == 429 else "Forbidden"
                await self._send_json(writer, verdict.status_code, reason_phrase, payload)
                return

            if method == "POST":
                if path == "/v1/ci/verify":
                    if self.ci_verifier is None:
                        await self._send_json(
                            writer,
                            501,
                            "Not Implemented",
                            {"error": "CI_VERIFIER_DISABLED", "detail": "This peer is not serving decentralized CI verification."},
                        )
                        return
                    try:
                        payload = json.loads(req_body.decode("utf-8"))
                    except Exception:
                        await self._send_json(writer, 400, "Bad Request", {"error": "INVALID_JSON"})
                        return
                    if headers.get("x-hidingface-encrypted") != "1" or not payload.get("encrypted") or "envelope" not in payload:
                        await self._send_json(
                            writer,
                            426,
                            "Upgrade Required",
                            {
                                "error": "ENCRYPTION_REQUIRED",
                                "detail": "Decentralized CI verification requires Hybrid PQ E2EE (X-HidingFace-Encrypted: 1).",
                                "kem_public_key_b64": self.ci_verifier.kem_keypair.public_key_b64,
                                "kem_alg": self.ci_verifier.kem_keypair.kem_alg,
                            },
                        )
                        return
                    try:
                        reply = await asyncio.to_thread(self.ci_verifier.process_encrypted_job, payload["envelope"])
                    except CINodePausedError as exc:
                        await self._send_json(writer, 503, "Service Unavailable", {"error": "NODE_PAUSED", "detail": str(exc)})
                        return
                    except (EncryptionError, CIMeshError, SecurityError, KeyError, ValueError) as exc:
                        self.sentinel.record_auth_failure(client_source)
                        await self._send_json(writer, 400, "Bad Request", {"error": "CI_VERIFICATION_REJECTED", "detail": str(exc)})
                        return
                    await self._send_json(writer, 200, "OK", reply)
                    return

                if path == "/v1/swarms/relay":
                    if len(req_body) > 256 * 1024:
                        await self._send_json(writer, 413, "Payload Too Large", {"error": "RELAY_PAYLOAD_TOO_LARGE"})
                        return
                    try:
                        msg = json.loads(req_body.decode("utf-8"))
                    except Exception:
                        await self._send_json(writer, 400, "Bad Request", {"error": "INVALID_JSON"})
                        return
                    required_fields = ("message_id", "swarm_id", "epoch", "sender_id", "kind", "nonce_b64", "ciphertext_b64")
                    if not isinstance(msg, dict) or not all(k in msg for k in required_fields):
                        await self._send_json(
                            writer,
                            400,
                            "Bad Request",
                            {"error": "INVALID_ENCRYPTED_SWARM_MESSAGE", "detail": "Blind relay accepts ciphertext EncryptedSwarmMessage envelopes only."},
                        )
                        return
                    sid = str(msg["swarm_id"]).strip()
                    if not sid or len(sid) > 64 or "/" in sid or ".." in sid:
                        await self._send_json(writer, 400, "Bad Request", {"error": "INVALID_SWARM_ID"})
                        return
                    bucket = self._blind_swarm_relay.setdefault(sid, [])
                    bucket.append(msg)
                    if len(bucket) > 256:
                        del bucket[:-256]
                    await self._send_json(
                        writer,
                        200,
                        "OK",
                        {"relayed": True, "swarm_id": sid, "message_id": str(msg["message_id"]), "blind_ciphertext_only": True},
                    )
                    return

                if path == "/v1/gossip/peers":
                    if len(req_body) > 256 * 1024:
                        await self._send_json(writer, 413, "Payload Too Large", {"error": "GOSSIP_PAYLOAD_TOO_LARGE"})
                        return
                    try:
                        data = json.loads(req_body.decode("utf-8"))
                    except Exception:
                        await self._send_json(writer, 400, "Bad Request", {"error": "INVALID_JSON"})
                        return
                    raw_peers = data.get("peers", [])
                    if not isinstance(raw_peers, list) or len(raw_peers) > 64:
                        await self._send_json(writer, 400, "Bad Request", {"error": "INVALID_GOSSIP_BATCH"})
                        return
                    parsed_anns: list[SignedPeerAnnouncement] = []
                    for item in raw_peers:
                        if isinstance(item, dict):
                            try:
                                parsed_anns.append(SignedPeerAnnouncement.from_dict(item))
                            except Exception:
                                continue
                    merged = self.gossip_table.merge(parsed_anns)
                    for ann in self.gossip_table.discover():
                        if ann.endpoint_url != self.url:
                            self._known_peers.add(ann.endpoint_url)
                    await self._send_json(
                        writer,
                        200,
                        "OK",
                        {"merged": merged, "total_live_peers": len(self.gossip_table.discover())},
                    )
                    return

                await self._send_json(writer, 404, "Not Found", {"error": "NOT_FOUND"})
                return

            if path == "/v1/health":
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {
                        "status": "ok",
                        "policy_id": self.policy.policy_id,
                        "models": len(self.store.list_manifests()),
                        "peers": len(self._known_peers),
                        "zero_pii_logging": True,
                    },
                )
                return

            if path == "/v1/capabilities":
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {
                        "protocol_versions": [PROTOCOL_VERSION],
                        "schema_major": SUPPORTED_SCHEMA_MAJOR,
                        "hash_algorithms": list(supported_hash_algorithms()),
                        "signature_algorithms": list(supported_signature_algorithms()),
                        "kem_algorithms": list(supported_kem_algorithms()),
                        "post_quantum_native": post_quantum_native_available(),
                        "pq_kem_native": pq_kem_native_available(),
                        "private_decentralized_ci": self.ci_verifier is not None,
                        "p2p_vcs_sync": True,
                        "blind_swarm_relay": True,
                        "signed_peer_gossip": True,
                        "policy_id": self.policy.policy_id,
                        "zero_pii_logging": True,
                        "revocation_enforced": True,
                    },
                )
                return

            if path == "/v1/ci/info":
                if self.ci_verifier is None:
                    await self._send_json(writer, 200, "OK", {"enabled": False})
                else:
                    info = self.ci_verifier.public_info()
                    info["enabled"] = True
                    await self._send_json(writer, 200, "OK", info)
                return

            if path == "/v1/peers":
                await self._send_json(writer, 200, "OK", {"peers": sorted(self._known_peers)})
                return

            if path == "/v1/gossip/peers":
                live_anns = self.gossip_table.discover()
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {"signed_gossip": True, "peers": [a.to_dict() for a in live_anns]},
                )
                return

            if path == "/v1/leaderboard":
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {
                        "zero_pii": True,
                        "entries": [e.to_dict() for e in self.leaderboard.ranked(limit=50)],
                    },
                )
                return

            if path == "/v1/vcs/head":
                vcs = HidingFaceVCS(self.store.state_dir / "vcs")
                if not vcs.is_initialized():
                    await self._send_json(writer, 200, "OK", {"initialized": False, "head": None})
                else:
                    history = vcs.list_commits()
                    await self._send_json(
                        writer,
                        200,
                        "OK",
                        {
                            "initialized": True,
                            "head": vcs.head,
                            "commits": len(history),
                            "history": history,
                            "governance": vcs.governance.to_dict(),
                            "genesis_governance": vcs.genesis_governance.to_dict(),
                        },
                    )
                return

            if path.startswith("/v1/vcs/commits/"):
                chash = path.removeprefix("/v1/vcs/commits/").strip()
                try:
                    chash = validate_digest_hex(chash)
                except SecurityError as exc:
                    await self._send_json(writer, 400, "Bad Request", {"error": str(exc)})
                    return
                vcs = HidingFaceVCS(self.store.state_dir / "vcs")
                try:
                    commit = vcs.get_commit(chash)
                except FileNotFoundError:
                    self.sentinel.record_not_found_probe(client_source)
                    await self._send_json(writer, 404, "Not Found", {"error": "COMMIT_NOT_FOUND"})
                    return
                await self._send_json(writer, 200, "OK", commit.to_dict())
                return

            if path.startswith("/v1/vcs/blobs/"):
                digest = path.removeprefix("/v1/vcs/blobs/").strip()
                try:
                    digest = validate_digest_hex(digest)
                except SecurityError as exc:
                    await self._send_json(writer, 400, "Bad Request", {"error": str(exc)})
                    return
                vcs = HidingFaceVCS(self.store.state_dir / "vcs")
                try:
                    blob_bytes = vcs.get_blob(digest)
                except FileNotFoundError:
                    self.sentinel.record_not_found_probe(client_source)
                    await self._send_json(writer, 404, "Not Found", {"error": "BLOB_NOT_FOUND"})
                    return
                await self._send_response(writer, 200, "OK", blob_bytes, content_type="application/octet-stream")
                return

            if path.startswith("/v1/swarms/relay/"):
                sid = path.removeprefix("/v1/swarms/relay/").strip()
                if not sid or len(sid) > 64 or "/" in sid or ".." in sid:
                    await self._send_json(writer, 400, "Bad Request", {"error": "INVALID_SWARM_ID"})
                    return
                msgs = list(self._blind_swarm_relay.get(sid, []))
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {"swarm_id": sid, "blind_ciphertext_only": True, "messages": msgs},
                )
                return

            if path == "/v1/compute/offers":
                mesh = ComputeMeshRegistry(self.store.state_dir / "compute_mesh.json")
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {"offers": [o.to_dict() for o in mesh.list_offers()]},
                )
                return

            if path == "/v1/arsi/tasks":
                board = ArsiTaskBoard(self.store.state_dir / "arsi_tasks.json")
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {"tasks": [t.to_dict() for t in board.list_tasks()]},
                )
                return

            if path == "/v1/catalog":
                trust = ModelTrustRegistry(self.store.state_dir / "model_trust.json")
                grouped = auto_group_manifests(self.store.list_manifests(), trust)
                await self._send_json(writer, 200, "OK", grouped)
                return

            if path == "/v1/swarms":
                coord = SwarmCoordinator(self.store.state_dir / "swarms.json")
                await self._send_json(writer, 200, "OK", {"swarms": coord.list_swarms(), "e2ee_protected": True})
                return

            if path == "/v1/models":
                catalog = []
                for m in self.store.list_manifests():
                    decision = evaluate_manifest(m, self.policy, TransferAction.DOWNLOAD)
                    catalog.append(
                        {
                            "model_id": m.metadata.model_id,
                            "version": m.metadata.version,
                            "merkle_root": m.merkle_root,
                            "total_bytes": m.total_bytes,
                            "total_chunks": m.total_chunks,
                            "tier": decision.tier.value,
                            "attestation_required": decision.attestation_required,
                        }
                    )
                await self._send_json(writer, 200, "OK", {"policy_id": self.policy.policy_id, "models": catalog})
                return

            if path.startswith("/v1/manifests/"):
                ref = path.removeprefix("/v1/manifests/")
                try:
                    manifest = self.store.get_manifest(ref)
                except FileNotFoundError:
                    self.sentinel.record_not_found_probe(client_source)
                    await self._send_json(writer, 404, "Not Found", {"error": "MANIFEST_NOT_FOUND"})
                    return
                self.stats["manifests_served"] += 1
                await self._send_json(writer, 200, "OK", manifest.to_dict())
                return

            if path.startswith("/v1/chunks/"):
                rest = path.removeprefix("/v1/chunks/").split("/")
                if len(rest) != 2:
                    await self._send_json(writer, 400, "Bad Request", {"error": "INVALID_CHUNK_ROUTE"})
                    return
                merkle_root, chunk_sha = rest[0], rest[1]
                try:
                    merkle_root = validate_digest_hex(merkle_root)
                    chunk_sha = validate_sha256(chunk_sha)
                except SecurityError as exc:
                    await self._send_json(writer, 400, "Bad Request", {"error": str(exc)})
                    return

                chunk_manifest = self._find_manifest_containing_chunk(merkle_root, chunk_sha)
                if chunk_manifest is None:
                    self.sentinel.record_not_found_probe(client_source)
                    await self._send_json(writer, 404, "Not Found", {"error": "CHUNK_NOT_IN_MANIFEST"})
                    return
                manifest = chunk_manifest

                sched = OperatorSchedulePolicy.load(self.store.state_dir / "schedule.json")
                sched_ok, sched_reason = sched.is_role_active("seeding")
                if not sched_ok:
                    await self._send_json(
                        writer,
                        503,
                        "Service Unavailable",
                        {"error": "NODE_PAUSED", "detail": sched_reason},
                    )
                    return

                if self.enforce_anti_leech:
                    if not self.sentinel.check_anti_leech(
                        client_source=client_source,
                        free_bootstrap_chunks=self.free_bootstrap_chunks,
                        is_verified_seeder=(verified_seeder_mask is not None),
                    ):
                        self.stats["leech_throttles"] += 1
                        await self._send_json(
                            writer,
                            429,
                            "Too Many Requests",
                            {
                                "error": "LEECH_THROTTLED",
                                "detail": "Free bootstrap chunk quota reached; seed verified chunks and attach X-HidingFace-Seeder-Proof for priority bandwidth.",
                            },
                        )
                        return

                decision = evaluate_manifest(manifest, self.policy, TransferAction.DOWNLOAD)
                if not decision.allowed:
                    self.stats["compliance_denials"] += 1
                    self.ledger.append(
                        action=TransferAction.DOWNLOAD,
                        model_id=manifest.metadata.model_id,
                        merkle_root=manifest.merkle_root,
                        policy_id=self.policy.policy_id,
                        tier=decision.tier,
                        outcome="denied_policy_blocked",
                    )
                    await self._send_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "error": "POLICY_BLOCKED",
                            "policy_id": self.policy.policy_id,
                            "reasons": list(decision.reasons),
                        },
                    )
                    return

                token: ComplianceAttestationToken | None = None
                if decision.attestation_required:
                    raw_hdr = headers.get("x-hidingface-attestation", "").strip()
                    if not raw_hdr:
                        self.stats["compliance_denials"] += 1
                        self.ledger.append(
                            action=TransferAction.DOWNLOAD,
                            model_id=manifest.metadata.model_id,
                            merkle_root=manifest.merkle_root,
                            policy_id=self.policy.policy_id,
                            tier=decision.tier,
                            outcome="denied_missing_attestation",
                        )
                        await self._send_json(
                            writer,
                            403,
                            "Forbidden",
                            {
                                "error": "COMPLIANCE_ATTESTATION_REQUIRED",
                                "policy_id": self.policy.policy_id,
                                "minimum_assurance": decision.minimum_assurance.value,
                                "reasons": list(decision.reasons),
                            },
                        )
                        return
                    try:
                        token = decode_token_header(raw_hdr)
                        verify_attestation_token(
                            token=token,
                            registry=self.trusted_issuers,
                            required_action=TransferAction.DOWNLOAD,
                            minimum_assurance=decision.minimum_assurance,
                            max_ttl_seconds=self.policy.max_attestation_ttl_seconds,
                            revocations=self.revocations,
                        )
                    except AttestationError as exc:
                        self.stats["compliance_denials"] += 1
                        self.sentinel.record_auth_failure(client_source)
                        self.ledger.append(
                            action=TransferAction.DOWNLOAD,
                            model_id=manifest.metadata.model_id,
                            merkle_root=manifest.merkle_root,
                            policy_id=self.policy.policy_id,
                            tier=decision.tier,
                            outcome="denied_invalid_attestation",
                        )
                        await self._send_json(
                            writer,
                            403,
                            "Forbidden",
                            {"error": "ATTESTATION_INVALID", "detail": str(exc)},
                        )
                        return

                    self.stats["attested_transfers"] += 1
                    self.ledger.append(
                        action=TransferAction.DOWNLOAD,
                        model_id=manifest.metadata.model_id,
                        merkle_root=manifest.merkle_root,
                        policy_id=self.policy.policy_id,
                        tier=decision.tier,
                        outcome="allowed_attested",
                        token=token,
                    )

                try:
                    data = self.store.get_chunk(chunk_sha)
                except FileNotFoundError:
                    await self._send_json(writer, 404, "Not Found", {"error": "CHUNK_MISSING"})
                    return

                if self._corrupt_chunk_sha and (
                    self._corrupt_chunk_sha == "*" or chunk_sha == self._corrupt_chunk_sha
                ) and len(data) > 0:
                    data = bytes([data[0] ^ 0xFF]) + data[1:]

                self.stats["chunks_served"] += 1
                await self._send_response(writer, 200, "OK", data, content_type="application/octet-stream")
                return

            await self._send_json(writer, 404, "Not Found", {"error": "ROUTE_NOT_FOUND"})
        except asyncio.TimeoutError:
            pass
        except Exception:
            try:
                await self._send_json(writer, 500, "Internal Error", {"error": "INTERNAL_ERROR"})
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class SwarmClient:
    """Multi-peer P2P downloader with PEX, Merkle verification, and peer quarantine."""

    def __init__(
        self,
        store: ModelStore,
        policy: PolicyRulepack,
        proxy_url: str | None = None,
        concurrency: int = 4,
        revocations: RevocationList | None = None,
        seeder_identity: SeederIdentity | None = None,
    ) -> None:
        self.store = store
        self.policy = policy
        self.proxy_url = proxy_url
        self.concurrency = max(1, concurrency)
        self.revocations = revocations
        self.seeder_identity = seeder_identity

    async def capabilities(self, peer_url: str) -> dict[str, Any]:
        status, _, body = await _http_get(
            peer_url, "/v1/capabilities", proxy_url=self.proxy_url, timeout=10.0
        )
        if status != 200:
            raise SwarmError(f"Peer {peer_url} returned HTTP {status} for /v1/capabilities.")
        return json.loads(body.decode("utf-8"))

    async def discover_peers(self, seed_peers: list[str]) -> list[str]:
        """Expand seed peers via Peer Exchange (/v1/peers) with zero central tracker."""
        seen: list[str] = []
        seen_set: set[str] = set()
        for p in seed_peers:
            clean = validate_peer_url(p)
            if clean not in seen_set:
                seen.append(clean)
                seen_set.add(clean)

        for peer in list(seen):
            try:
                status, _, body = await _http_get(peer, "/v1/peers", proxy_url=self.proxy_url, timeout=5.0)
                if status == 200:
                    data = json.loads(body.decode("utf-8"))
                    for extra in data.get("peers", []):
                        try:
                            clean_extra = validate_peer_url(str(extra))
                            if clean_extra not in seen_set:
                                seen.append(clean_extra)
                                seen_set.add(clean_extra)
                        except SecurityError:
                            continue
            except Exception:
                continue
        return seen

    async def fetch_manifest(self, ref: str, peers: list[str]) -> ModelManifest:
        last_err = "no peers responded"
        for peer in peers:
            try:
                status, _, body = await _http_get(
                    peer, f"/v1/manifests/{ref}", proxy_url=self.proxy_url, timeout=10.0
                )
                if status == 200:
                    manifest = ModelManifest.from_dict(json.loads(body.decode("utf-8")))
                    ok, errors = self.store.verify_manifest(
                        manifest, check_chunks_present=False, revocations=self.revocations
                    )
                    if not ok:
                        last_err = f"peer {peer} served invalid manifest: {'; '.join(errors)}"
                        continue
                    self.store.save_manifest(manifest)
                    return manifest
                last_err = f"peer {peer} returned HTTP {status}"
            except Exception as exc:
                last_err = f"peer {peer} error: {exc}"
        raise SwarmError(f"Could not fetch verified manifest '{ref}' from swarm: {last_err}")

    async def pull_model(
        self,
        ref: str,
        seed_peers: list[str],
        attestation: ComplianceAttestationToken | None = None,
        output_dir: Path | None = None,
        manifest_override: ModelManifest | None = None,
    ) -> PullReport:
        if not seed_peers:
            raise SwarmError("At least one seed peer URL is required to pull from the P2P swarm.")

        peers = await self.discover_peers(seed_peers)
        manifest = manifest_override or await self.fetch_manifest(ref, peers)

        decision = evaluate_manifest(manifest, self.policy, TransferAction.DOWNLOAD)
        if not decision.allowed:
            raise ComplianceDeniedError(
                f"Local policy '{self.policy.policy_id}' blocks model '{manifest.metadata.model_id}': "
                + "; ".join(decision.reasons)
            )
        if decision.attestation_required and attestation is None:
            raise ComplianceDeniedError(
                f"Model '{manifest.metadata.model_id}' is classified as '{decision.tier.value}' under policy "
                f"'{self.policy.policy_id}' and requires a valid ComplianceAttestationToken (minimum assurance: "
                f"{decision.minimum_assurance.value})."
            )

        req_headers: dict[str, str] = {}
        if attestation is not None:
            req_headers["X-HidingFace-Attestation"] = encode_token_header(attestation)
        if self.seeder_identity is not None:
            req_headers["X-HidingFace-Seeder-Proof"] = encode_seeder_proof_header(
                create_seeder_mask_proof(self.seeder_identity)
            )

        all_chunks = [c for entry in manifest.files for c in entry.chunks]
        missing = [c for c in all_chunks if not self.store.has_chunk(c.sha256)]
        cached_count = len(all_chunks) - len(missing)
        # Randomize chunk fetch order to reduce sequential traffic-analysis correlation across peers
        secrets.SystemRandom().shuffle(missing)

        quarantined: set[str] = set()
        used_peers: set[str] = set()
        sem = asyncio.Semaphore(self.concurrency)

        async def _download_one(chunk_idx: int, chunk_sha: str, expected_size: int) -> None:
            async with sem:
                active_peers = [p for p in peers if p not in quarantined]
                if not active_peers:
                    raise SwarmError("All peers were quarantined after serving corrupted or invalid data.")
                # Round-robin starting peer across parallel chunks for true multi-peer striping
                rotated = active_peers[chunk_idx % len(active_peers) :] + active_peers[: chunk_idx % len(active_peers)]
                last_error: Exception | None = None
                for peer in rotated:
                    if peer in quarantined:
                        continue
                    try:
                        status, _, body = await _http_get(
                            peer,
                            f"/v1/chunks/{manifest.merkle_root}/{chunk_sha}",
                            headers=req_headers,
                            proxy_url=self.proxy_url,
                            timeout=20.0,
                        )
                        if status == 403:
                            detail = body.decode("utf-8", errors="replace")
                            raise ComplianceDeniedError(f"Peer {peer} denied covered model transfer (403): {detail}")
                        if status != 200:
                            last_error = SwarmError(f"Peer {peer} returned HTTP {status} for chunk {chunk_sha[:12]}")
                            continue
                        if len(body) != expected_size:
                            quarantined.add(peer)
                            last_error = SecurityError(
                                f"Peer {peer} sent wrong size for chunk {chunk_sha[:12]} ({len(body)} != {expected_size})"
                            )
                            continue
                        try:
                            self.store.put_chunk(body, expected_sha256=chunk_sha)
                        except SecurityError as exc:
                            quarantined.add(peer)
                            last_error = exc
                            continue
                        used_peers.add(peer)
                        return
                    except ComplianceDeniedError:
                        raise
                    except Exception as exc:
                        last_error = exc
                        continue
                raise SwarmError(f"Failed to fetch verified chunk {chunk_sha[:12]}: {last_error}")

        await asyncio.gather(*(_download_one(i, c.sha256, c.size) for i, c in enumerate(missing)))
        out_path = self.store.assemble_model(manifest, output_dir=output_dir)

        return PullReport(
            model_id=manifest.metadata.model_id,
            merkle_root=manifest.merkle_root,
            output_dir=out_path,
            total_chunks=len(all_chunks),
            downloaded_chunks=len(missing),
            cached_chunks=cached_count,
            peers_used=sorted(used_peers),
            quarantined_peers=sorted(quarantined),
            tier=decision.tier,
        )


def broadcast_lan_presence(node_url: str, port: int = LAN_DISCOVERY_PORT) -> None:
    """Broadcast a lightweight UDP LAN presence announcement for local-network P2P swarms."""
    payload = LAN_DISCOVERY_MAGIC + b"|" + validate_peer_url(node_url).encode("utf-8")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(payload, ("255.255.255.255", port))
