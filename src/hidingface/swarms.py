"""Autonomous Encrypted Swarm Formation and Group-Key Coordination.

Allows peers, Courage ARSI agents, compute slices, and seeders to dynamically
form, join, coordinate, and dissolve encrypted swarms directly inside Hiding Face:

- `seed_swarm`: multi-peer model/quant/LoRA seeding cluster
- `inference_swarm`: distributed free or crypto-paid inference pool
- `agent_swarm`: coordinated multi-agent Courage/Pi ARSI or LoRA training swarm

Every swarm protects all internal messages, reasoning traces, task handoffs,
and uploaded files with an ephemeral 256-bit `AES-256-GCM` Swarm Group Key
wrapped individually to each member's Hybrid Post-Quantum `HybridKemKeyPair`
(`x25519+ml-kem-768`). When a member leaves or is slashed, `rotate_group_key()`
rotates the group key and re-wraps ONLY to remaining active members (forward
secrecy).
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from hidingface._io import atomic_write_text, file_lock
from hidingface.crypto import canonical_json_bytes
from hidingface.e2ee import (
    EncryptedEnvelope,
    EncryptionError,
    HybridKemKeyPair,
    open_envelope,
    seal_envelope,
)


class SwarmKind(StrEnum):
    SEED_SWARM = "seed_swarm"
    INFERENCE_SWARM = "inference_swarm"
    AGENT_SWARM = "agent_swarm"


@dataclass(frozen=True)
class SwarmMember:
    member_id: str
    role: str  # e.g. "coordinator", "courage_agent", "seeder", "compute_slice", "verifier"
    kem_public_key_b64: str
    kem_alg: str
    endpoint_url: str = ""
    joined_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "member_id": self.member_id,
            "role": self.role,
            "kem_public_key_b64": self.kem_public_key_b64,
            "kem_alg": self.kem_alg,
            "endpoint_url": self.endpoint_url,
            "joined_at": self.joined_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SwarmMember:
        return cls(
            member_id=str(data["member_id"]),
            role=str(data["role"]),
            kem_public_key_b64=str(data["kem_public_key_b64"]),
            kem_alg=str(data["kem_alg"]),
            endpoint_url=str(data.get("endpoint_url", "")),
            joined_at=int(data.get("joined_at", 0)),
        )


@dataclass(frozen=True)
class EncryptedSwarmMessage:
    message_id: str
    swarm_id: str
    epoch: int
    sender_id: str
    kind: str  # "message", "reasoning_trace", "task_handoff", "training_update", "file_ref"
    timestamp: int
    nonce_b64: str
    ciphertext_b64: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id,
            "swarm_id": self.swarm_id,
            "epoch": self.epoch,
            "sender_id": self.sender_id,
            "kind": self.kind,
            "timestamp": self.timestamp,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EncryptedSwarmMessage:
        return cls(
            message_id=str(data["message_id"]),
            swarm_id=str(data["swarm_id"]),
            epoch=int(data["epoch"]),
            sender_id=str(data["sender_id"]),
            kind=str(data["kind"]),
            timestamp=int(data["timestamp"]),
            nonce_b64=str(data["nonce_b64"]),
            ciphertext_b64=str(data["ciphertext_b64"]),
        )


class SwarmCoordinator:
    """Durable, E2EE swarm formation registry and encrypted reasoning/message bus."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._swarms: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self._swarms = dict(data.get("swarms", {}))

    def _save(self) -> None:
        atomic_write_text(self.path, json.dumps({"swarms": self._swarms}, indent=2, sort_keys=True) + "\n")

    @staticmethod
    def _wrap_group_key_for_members(
        swarm_id: str,
        epoch: int,
        group_key: bytes,
        members: dict[str, dict[str, Any]],
    ) -> dict[str, dict[str, str]]:
        aad = f"hidingface:swarm:key:v1:{swarm_id}:{epoch}".encode("utf-8")
        wrapped: dict[str, dict[str, str]] = {}
        for mid, mdata in members.items():
            env = seal_envelope(
                group_key,
                recipient_public_key_b64=str(mdata["kem_public_key_b64"]),
                recipient_kem_alg=str(mdata["kem_alg"]),
                aad=aad,
            )
            wrapped[mid] = env.to_dict()
        return wrapped

    def form_swarm(
        self,
        name: str,
        kind: SwarmKind,
        founder_id: str,
        founder_kem_keypair: HybridKemKeyPair,
        topic_or_model_root: str = "",
        founder_endpoint: str = "",
    ) -> dict[str, Any]:
        """Form a new encrypted swarm and wrap its initial 256-bit group key to the founder."""
        swarm_id = f"swarm_{secrets.token_hex(8)}"
        now = int(time.time())
        group_key = secrets.token_bytes(32)
        founder = SwarmMember(
            member_id=founder_id,
            role="coordinator",
            kem_public_key_b64=founder_kem_keypair.public_key_b64,
            kem_alg=founder_kem_keypair.kem_alg,
            endpoint_url=founder_endpoint,
            joined_at=now,
        )
        members = {founder_id: founder.to_dict()}
        wrapped = self._wrap_group_key_for_members(swarm_id, 1, group_key, members)
        record: dict[str, Any] = {
            "swarm_id": swarm_id,
            "name": name.strip(),
            "kind": kind.value,
            "topic_or_model_root": topic_or_model_root.lower(),
            "epoch": 1,
            "created_at": now,
            "members": members,
            "wrapped_keys_by_epoch": {"1": wrapped},
            "messages": [],
        }
        with file_lock(self.path):
            self._load()
            self._swarms[swarm_id] = record
            self._save()
        return self.public_summary(swarm_id)

    @staticmethod
    def _unwrap_group_key_from_record(
        sw: dict[str, Any],
        swarm_id: str,
        member_id: str,
        member_kem_keypair: HybridKemKeyPair,
        epoch: int | None = None,
    ) -> bytes:
        ep = int(sw["epoch"]) if epoch is None else int(epoch)
        epoch_map = sw.get("wrapped_keys_by_epoch", {}).get(str(ep), {})
        env_dict = epoch_map.get(member_id)
        if env_dict is None:
            raise EncryptionError(f"Member '{member_id}' has no wrapped group key for swarm '{swarm_id}' epoch {ep}.")
        aad = f"hidingface:swarm:key:v1:{swarm_id}:{ep}".encode("utf-8")
        return open_envelope(EncryptedEnvelope.from_dict(env_dict), member_kem_keypair, expected_aad=aad)

    def unwrap_group_key(
        self,
        swarm_id: str,
        member_id: str,
        member_kem_keypair: HybridKemKeyPair,
        epoch: int | None = None,
    ) -> bytes:
        self._load()
        sw = self._swarms.get(swarm_id)
        if sw is None:
            raise KeyError(f"Swarm '{swarm_id}' not found.")
        return self._unwrap_group_key_from_record(sw, swarm_id, member_id, member_kem_keypair, epoch=epoch)

    def join_swarm(
        self,
        swarm_id: str,
        sponsor_id: str,
        sponsor_kem_keypair: HybridKemKeyPair,
        new_member: SwarmMember,
    ) -> dict[str, Any]:
        """Admit a new peer/agent into an encrypted swarm by wrapping the current group key to it."""
        with file_lock(self.path):
            self._load()
            sw = self._swarms.get(swarm_id)
            if sw is None:
                raise KeyError(f"Swarm '{swarm_id}' not found.")
            group_key = self._unwrap_group_key_from_record(sw, swarm_id, sponsor_id, sponsor_kem_keypair)
            ep = int(sw["epoch"])
            sw["members"][new_member.member_id] = new_member.to_dict()
            aad = f"hidingface:swarm:key:v1:{swarm_id}:{ep}".encode("utf-8")
            env = seal_envelope(
                group_key,
                recipient_public_key_b64=new_member.kem_public_key_b64,
                recipient_kem_alg=new_member.kem_alg,
                aad=aad,
            )
            sw["wrapped_keys_by_epoch"][str(ep)][new_member.member_id] = env.to_dict()
            self._save()
            return self._public_summary_from_record(sw)

    def remove_member_and_rotate_key(
        self,
        swarm_id: str,
        actor_id: str,
        actor_kem_keypair: HybridKemKeyPair,
        target_member_id: str,
    ) -> int:
        """Remove a departed or slashed peer and rotate the group key for forward secrecy."""
        with file_lock(self.path):
            self._load()
            sw = self._swarms.get(swarm_id)
            if sw is None:
                raise KeyError(f"Swarm '{swarm_id}' not found.")
            # Verify actor holds current epoch key before authorizing rotation
            self._unwrap_group_key_from_record(sw, swarm_id, actor_id, actor_kem_keypair)
            sw["members"].pop(target_member_id, None)
            new_epoch = int(sw["epoch"]) + 1
            new_group_key = secrets.token_bytes(32)
            sw["epoch"] = new_epoch
            sw["wrapped_keys_by_epoch"][str(new_epoch)] = self._wrap_group_key_for_members(
                swarm_id, new_epoch, new_group_key, sw["members"]
            )
            self._save()
            return new_epoch

    def post_encrypted_message(
        self,
        swarm_id: str,
        sender_id: str,
        sender_kem_keypair: HybridKemKeyPair,
        payload: dict[str, Any],
        kind: str = "message",
    ) -> EncryptedSwarmMessage:
        """Encrypt a message, reasoning trace, or training update under the swarm's AES-256-GCM group key."""
        with file_lock(self.path):
            self._load()
            sw = self._swarms.get(swarm_id)
            if sw is None:
                raise KeyError(f"Swarm '{swarm_id}' not found.")
            ep = int(sw["epoch"])
            group_key = self._unwrap_group_key_from_record(sw, swarm_id, sender_id, sender_kem_keypair, epoch=ep)
            msg_id = f"smsg_{secrets.token_hex(10)}"
            nonce = secrets.token_bytes(12)
            aad = f"hidingface:swarm:msg:v1:{swarm_id}:{ep}:{sender_id}:{kind}".encode("utf-8")
            ct = AESGCM(group_key).encrypt(nonce, canonical_json_bytes(payload), aad)
            msg = EncryptedSwarmMessage(
                message_id=msg_id,
                swarm_id=swarm_id,
                epoch=ep,
                sender_id=sender_id,
                kind=kind,
                timestamp=int(time.time()),
                nonce_b64=base64.b64encode(nonce).decode("ascii"),
                ciphertext_b64=base64.b64encode(ct).decode("ascii"),
            )
            sw["messages"].append(msg.to_dict())
            self._save()
            return msg

    def read_encrypted_messages(
        self,
        swarm_id: str,
        member_id: str,
        member_kem_keypair: HybridKemKeyPair,
    ) -> list[dict[str, Any]]:
        """Decrypt all swarm messages/reasoning traces for epochs this member holds keys for."""
        self._load()
        sw = self._swarms.get(swarm_id)
        if sw is None:
            raise KeyError(f"Swarm '{swarm_id}' not found.")
        key_cache: dict[int, bytes] = {}
        decrypted: list[dict[str, Any]] = []
        for raw in sw.get("messages", []):
            msg = EncryptedSwarmMessage.from_dict(raw)
            if msg.epoch not in key_cache:
                try:
                    key_cache[msg.epoch] = self._unwrap_group_key_from_record(
                        sw, swarm_id, member_id, member_kem_keypair, epoch=msg.epoch
                    )
                except EncryptionError:
                    continue  # Forward secrecy: departed/removed member cannot read newer epochs
            aad = f"hidingface:swarm:msg:v1:{swarm_id}:{msg.epoch}:{msg.sender_id}:{msg.kind}".encode("utf-8")
            try:
                pt = AESGCM(key_cache[msg.epoch]).decrypt(
                    base64.b64decode(msg.nonce_b64),
                    base64.b64decode(msg.ciphertext_b64),
                    aad,
                )
            except InvalidTag as exc:
                raise EncryptionError(f"Swarm message '{msg.message_id}' tampered.") from exc
            decrypted.append(
                {
                    "message_id": msg.message_id,
                    "epoch": msg.epoch,
                    "sender_id": msg.sender_id,
                    "kind": msg.kind,
                    "timestamp": msg.timestamp,
                    "payload": json.loads(pt.decode("utf-8")),
                }
            )
        return decrypted

    @staticmethod
    def _public_summary_from_record(sw: dict[str, Any]) -> dict[str, Any]:
        return {
            "swarm_id": sw["swarm_id"],
            "name": sw["name"],
            "kind": sw["kind"],
            "topic_or_model_root": sw["topic_or_model_root"],
            "epoch": sw["epoch"],
            "member_count": len(sw["members"]),
            "encrypted_message_count": len(sw["messages"]),
            "e2ee_protected": True,
        }

    def public_summary(self, swarm_id: str) -> dict[str, Any]:
        self._load()
        return self._public_summary_from_record(self._swarms[swarm_id])

    def list_swarms(self) -> list[dict[str, Any]]:
        self._load()
        return [self._public_summary_from_record(self._swarms[sid]) for sid in sorted(self._swarms.keys())]
