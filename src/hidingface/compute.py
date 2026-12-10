"""Decentralized LoRA Adapter Support and Bounded Compute Contribution Mesh.

Lets individuals contribute all or a bounded slice of their local GPU/VRAM/CPU
compute to the Hiding Face network for:
- P2P inference (`inference`)
- Decentralized LoRA fine-tuning & quantization (`lora_train`)
- Decentralized CI & ARSI P-vs-NP verification (`ci_verify`)

All compute settlement is non-custodial peer-to-peer via EIP-681 EVM crypto
(compatible with Rainbow Wallet, MetaMask, Rabby, and Coinbase Wallet).
"""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from hidingface._io import atomic_write_text, file_lock
from hidingface.crypto import DEFAULT_SIG_ALG, KeyPair, sign_payload, verify_payload
from hidingface.payments import PricingSchedule, validate_evm_address
from hidingface.security import SecurityError, validate_digest_hex, validate_peer_url


class ArtifactKind(StrEnum):
    BASE_MODEL = "base_model"
    LORA_ADAPTER = "lora_adapter"
    GGUF_QUANT = "gguf_quant"
    MERGED_CHECKPOINT = "merged_checkpoint"
    DATASET_MANIFEST = "dataset_manifest"


@dataclass(frozen=True)
class LoraAdapterSpec:
    """Verifiable metadata for LoRA / DoRA / QLoRA adapters stacked on a base model."""

    base_model_merkle_root: str
    rank: int
    alpha: float
    target_modules: tuple[str, ...] = ("q_proj", "v_proj")
    dropout: float = 0.0
    adapter_format: str = "safetensors"

    def __post_init__(self) -> None:
        validate_digest_hex(self.base_model_merkle_root)
        if self.rank < 1 or self.rank > 1024:
            raise ValueError("LoRA rank must be between 1 and 1024.")
        if self.alpha <= 0:
            raise ValueError("LoRA alpha must be positive.")
        if self.adapter_format.lower() not in ("safetensors", "gguf"):
            raise SecurityError(
                f"Unsafe LoRA adapter format '{self.adapter_format}': use 'safetensors' or 'gguf'."
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": ArtifactKind.LORA_ADAPTER.value,
            "base_model_merkle_root": self.base_model_merkle_root.lower(),
            "rank": self.rank,
            "alpha": self.alpha,
            "target_modules": list(self.target_modules),
            "dropout": self.dropout,
            "adapter_format": self.adapter_format.lower(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LoraAdapterSpec:
        return cls(
            base_model_merkle_root=str(data["base_model_merkle_root"]).lower(),
            rank=int(data["rank"]),
            alpha=float(data["alpha"]),
            target_modules=tuple(str(m) for m in data.get("target_modules", ("q_proj", "v_proj"))),
            dropout=float(data.get("dropout", 0.0)),
            adapter_format=str(data.get("adapter_format", "safetensors")).lower(),
        )


ALLOWED_COMPUTE_ROLES = frozenset({"inference", "lora_train", "ci_verify", "eval"})


@dataclass(frozen=True)
class ComputeSliceOffer:
    """Signed advertisement of a bounded local compute slice offered to the P2P mesh."""

    offer_id: str
    provider_mask_id: str
    provider_public_key: str
    endpoint_url: str
    accelerator: str  # e.g. "RTX-4090", "M4-Max", "CPU-AVX512"
    max_vram_gb: float
    max_gpu_percent: int  # 1..100 so individuals can share only part of their machine
    max_concurrent_jobs: int
    roles: tuple[str, ...]
    payout_address: str
    asset: str = "USDC"
    chain_id: int = 8453
    price_per_gpu_minute_atomic: int = 0
    issued_at: int = 0
    signature: str = ""
    sig_alg: str = DEFAULT_SIG_ALG

    def __post_init__(self) -> None:
        validate_peer_url(self.endpoint_url)
        validate_evm_address(self.payout_address)
        if not (1 <= self.max_gpu_percent <= 100):
            raise ValueError("max_gpu_percent must be between 1 and 100.")
        if self.max_vram_gb < 0 or self.max_concurrent_jobs < 1:
            raise ValueError("Invalid VRAM or concurrency bounds.")
        bad_roles = set(self.roles) - ALLOWED_COMPUTE_ROLES
        if not self.roles or bad_roles:
            raise ValueError(f"Unsupported compute roles: {sorted(bad_roles)}.")

    def signable_payload(self) -> dict[str, Any]:
        p: dict[str, Any] = {
            "offer_id": self.offer_id,
            "provider_mask_id": self.provider_mask_id,
            "provider_public_key": self.provider_public_key,
            "endpoint_url": self.endpoint_url,
            "accelerator": self.accelerator,
            "max_vram_gb": self.max_vram_gb,
            "max_gpu_percent": self.max_gpu_percent,
            "max_concurrent_jobs": self.max_concurrent_jobs,
            "roles": list(self.roles),
            "payout_address": self.payout_address,
            "asset": self.asset.upper(),
            "chain_id": self.chain_id,
            "price_per_gpu_minute_atomic": self.price_per_gpu_minute_atomic,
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
    def from_dict(cls, data: dict[str, Any]) -> ComputeSliceOffer:
        return cls(
            offer_id=str(data["offer_id"]),
            provider_mask_id=str(data["provider_mask_id"]),
            provider_public_key=str(data["provider_public_key"]),
            endpoint_url=str(data["endpoint_url"]),
            accelerator=str(data["accelerator"]),
            max_vram_gb=float(data["max_vram_gb"]),
            max_gpu_percent=int(data["max_gpu_percent"]),
            max_concurrent_jobs=int(data["max_concurrent_jobs"]),
            roles=tuple(str(r) for r in data["roles"]),
            payout_address=str(data["payout_address"]),
            asset=str(data.get("asset", "USDC")).upper(),
            chain_id=int(data.get("chain_id", 8453)),
            price_per_gpu_minute_atomic=int(data.get("price_per_gpu_minute_atomic", 0)),
            issued_at=int(data.get("issued_at", 0)),
            signature=str(data.get("signature", "")),
            sig_alg=str(data.get("sig_alg", DEFAULT_SIG_ALG)).strip().lower(),
        )


def create_compute_offer(
    provider_mask_id: str,
    provider_key: KeyPair,
    endpoint_url: str,
    accelerator: str,
    max_vram_gb: float,
    max_gpu_percent: int,
    roles: tuple[str, ...],
    payout_address: str,
    asset: str = "USDC",
    chain_id: int = 8453,
    price_per_gpu_minute_atomic: int = 0,
    max_concurrent_jobs: int = 2,
    now: int | None = None,
) -> ComputeSliceOffer:
    ts = int(time.time()) if now is None else int(now)
    unsigned = ComputeSliceOffer(
        offer_id=f"cslice_{secrets.token_hex(8)}",
        provider_mask_id=provider_mask_id,
        provider_public_key=provider_key.public_key_b64,
        endpoint_url=validate_peer_url(endpoint_url),
        accelerator=accelerator,
        max_vram_gb=max_vram_gb,
        max_gpu_percent=max_gpu_percent,
        max_concurrent_jobs=max_concurrent_jobs,
        roles=roles,
        payout_address=validate_evm_address(payout_address),
        asset=asset.upper(),
        chain_id=chain_id,
        price_per_gpu_minute_atomic=price_per_gpu_minute_atomic,
        issued_at=ts,
        signature="",
        sig_alg=provider_key.sig_alg,
    )
    sig = sign_payload(unsigned.signable_payload(), provider_key.private_key_b64, sig_alg=provider_key.sig_alg)
    return ComputeSliceOffer(
        offer_id=unsigned.offer_id,
        provider_mask_id=unsigned.provider_mask_id,
        provider_public_key=unsigned.provider_public_key,
        endpoint_url=unsigned.endpoint_url,
        accelerator=unsigned.accelerator,
        max_vram_gb=unsigned.max_vram_gb,
        max_gpu_percent=unsigned.max_gpu_percent,
        max_concurrent_jobs=unsigned.max_concurrent_jobs,
        roles=unsigned.roles,
        payout_address=unsigned.payout_address,
        asset=unsigned.asset,
        chain_id=unsigned.chain_id,
        price_per_gpu_minute_atomic=unsigned.price_per_gpu_minute_atomic,
        issued_at=unsigned.issued_at,
        signature=sig,
        sig_alg=unsigned.sig_alg,
    )


def verify_compute_offer(offer: ComputeSliceOffer) -> bool:
    return verify_payload(
        offer.signable_payload(), offer.signature, offer.provider_public_key, sig_alg=offer.sig_alg
    )


@dataclass(frozen=True)
class ComputeJob:
    """Decentralized job order for P2P LoRA training, inference, or CI verification."""

    job_id: str
    job_type: str  # "lora_train", "inference", "ci_verify", "eval"
    base_model_merkle_root: str
    dataset_digest: str
    lora_spec: LoraAdapterSpec | None
    max_budget_atomic: int
    asset: str = "USDC"
    chain_id: int = 8453
    status: str = "open"  # open -> claimed -> completed -> verified
    assigned_offer_id: str = ""
    output_merkle_root: str = ""
    created_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "job_type": self.job_type,
            "base_model_merkle_root": self.base_model_merkle_root,
            "dataset_digest": self.dataset_digest,
            "lora_spec": self.lora_spec.to_dict() if self.lora_spec else None,
            "max_budget_atomic": self.max_budget_atomic,
            "asset": self.asset,
            "chain_id": self.chain_id,
            "status": self.status,
            "assigned_offer_id": self.assigned_offer_id,
            "output_merkle_root": self.output_merkle_root,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComputeJob:
        ls = data.get("lora_spec")
        return cls(
            job_id=str(data["job_id"]),
            job_type=str(data["job_type"]),
            base_model_merkle_root=str(data["base_model_merkle_root"]).lower(),
            dataset_digest=str(data.get("dataset_digest", "")).lower(),
            lora_spec=LoraAdapterSpec.from_dict(ls) if isinstance(ls, dict) else None,
            max_budget_atomic=int(data["max_budget_atomic"]),
            asset=str(data.get("asset", "USDC")).upper(),
            chain_id=int(data.get("chain_id", 8453)),
            status=str(data.get("status", "open")),
            assigned_offer_id=str(data.get("assigned_offer_id", "")),
            output_merkle_root=str(data.get("output_merkle_root", "")),
            created_at=int(data.get("created_at", 0)),
        )


class ComputeMeshRegistry:
    """Durable peer-to-peer registry of bounded compute slices and LoRA/inference jobs."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._offers: dict[str, ComputeSliceOffer] = {}
        self._jobs: dict[str, ComputeJob] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self._offers = {o["offer_id"]: ComputeSliceOffer.from_dict(o) for o in data.get("offers", [])}
        self._jobs = {j["job_id"]: ComputeJob.from_dict(j) for j in data.get("jobs", [])}

    def _save(self) -> None:
        payload = {
            "offers": [o.to_dict() for o in self.list_offers()],
            "jobs": [j.to_dict() for j in self.list_jobs()],
        }
        atomic_write_text(self.path, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    def register_offer(self, offer: ComputeSliceOffer) -> ComputeSliceOffer:
        if not verify_compute_offer(offer):
            raise SecurityError("ComputeSliceOffer cryptographic signature verification failed.")
        with file_lock(self.path):
            self._load()
            self._offers[offer.offer_id] = offer
            self._save()
            return offer

    def list_offers(self, role: str | None = None) -> list[ComputeSliceOffer]:
        items = list(self._offers.values())
        if role:
            items = [o for o in items if role in o.roles]
        items.sort(key=lambda o: (o.price_per_gpu_minute_atomic, -o.max_vram_gb, o.offer_id))
        return items

    def post_job(
        self,
        job_type: str,
        base_model_merkle_root: str,
        max_budget_atomic: int,
        dataset_digest: str = "",
        lora_spec: LoraAdapterSpec | None = None,
        asset: str = "USDC",
        chain_id: int = 8453,
    ) -> ComputeJob:
        if job_type not in ALLOWED_COMPUTE_ROLES:
            raise ValueError(f"Unsupported job_type '{job_type}'.")
        validate_digest_hex(base_model_merkle_root)
        if dataset_digest:
            validate_digest_hex(dataset_digest)
        job = ComputeJob(
            job_id=f"cjob_{secrets.token_hex(8)}",
            job_type=job_type,
            base_model_merkle_root=base_model_merkle_root.lower(),
            dataset_digest=dataset_digest.lower(),
            lora_spec=lora_spec,
            max_budget_atomic=max(0, int(max_budget_atomic)),
            asset=asset.upper(),
            chain_id=chain_id,
            status="open",
            created_at=int(time.time()),
        )
        with file_lock(self.path):
            self._load()
            self._jobs[job.job_id] = job
            self._save()
            return job

    def complete_job(self, job_id: str, offer_id: str, output_merkle_root: str) -> ComputeJob:
        validate_digest_hex(output_merkle_root)
        with file_lock(self.path):
            self._load()
            job = self._jobs.get(job_id)
            if job is None:
                raise KeyError(f"ComputeJob '{job_id}' not found.")
            if offer_id not in self._offers:
                raise KeyError(f"ComputeSliceOffer '{offer_id}' not registered.")
            updated = ComputeJob(
                job_id=job.job_id,
                job_type=job.job_type,
                base_model_merkle_root=job.base_model_merkle_root,
                dataset_digest=job.dataset_digest,
                lora_spec=job.lora_spec,
                max_budget_atomic=job.max_budget_atomic,
                asset=job.asset,
                chain_id=job.chain_id,
                status="completed",
                assigned_offer_id=offer_id,
                output_merkle_root=output_merkle_root.lower(),
                created_at=job.created_at,
            )
            self._jobs[job_id] = updated
            self._save()
            return updated

    def list_jobs(self, status: str | None = None) -> list[ComputeJob]:
        items = list(self._jobs.values())
        if status:
            items = [j for j in items if j.status == status]
        items.sort(key=lambda j: (-j.created_at, j.job_id))
        return items


@dataclass(frozen=True)
class OperatorSchedulePolicy:
    """User- and agent-configurable opportunistic cluster schedule for local devices.

    Lets any person (or their local AI agent) stop seeding/inference/training
    instantly at any time, cap GPU/bandwidth usage, restrict work to off-peak
    hours (e.g. overnight 22:00 to 07:00), require AC power, or yield cleanly
    when CPU load rises.
    """

    paused: bool = False
    allow_seeding: bool = True
    allow_inference: bool = True
    allow_lora_train: bool = False
    allow_ci_verify: bool = True
    active_start_hour_utc: int | None = None  # 0..23 inclusive
    active_end_hour_utc: int | None = None    # 0..23 exclusive (wraps across midnight)
    require_ac_power: bool = False
    max_cpu_load_ratio: float | None = None   # e.g. 0.75 yields when load/cores > 0.75
    max_gpu_percent: int = 50
    max_upload_kbps: int | None = None

    def __post_init__(self) -> None:
        if not (1 <= self.max_gpu_percent <= 100):
            raise ValueError("max_gpu_percent must be between 1 and 100.")
        for h in (self.active_start_hour_utc, self.active_end_hour_utc):
            if h is not None and not (0 <= h <= 23):
                raise ValueError("Schedule hours must be in 0..23.")

    def _within_hours(self, hour_utc: int) -> bool:
        if self.active_start_hour_utc is None or self.active_end_hour_utc is None:
            return True
        start, end = self.active_start_hour_utc, self.active_end_hour_utc
        if start == end:
            return True
        if start < end:
            return start <= hour_utc < end
        # Wraps across midnight (e.g., 22 -> 7)
        return hour_utc >= start or hour_utc < end

    def is_role_active(
        self,
        role: str,
        now_hour_utc: int | None = None,
        on_ac_power: bool = True,
        cpu_load_ratio: float = 0.0,
    ) -> tuple[bool, str]:
        """Check whether this device is currently open for `role` (`seeding`, `inference`, `lora_train`, `ci_verify`)."""
        if self.paused:
            return False, "Operator paused node participation."
        role_flags = {
            "seeding": self.allow_seeding,
            "inference": self.allow_inference,
            "lora_train": self.allow_lora_train,
            "ci_verify": self.allow_ci_verify,
        }
        if role not in role_flags:
            return False, f"Unknown opportunistic role '{role}'."
        if not role_flags[role]:
            return False, f"Role '{role}' is disabled in operator schedule."
        hour = time.gmtime().tm_hour if now_hour_utc is None else int(now_hour_utc) % 24
        if not self._within_hours(hour):
            return (
                False,
                f"Outside operator active UTC window ({self.active_start_hour_utc}:00-{self.active_end_hour_utc}:00).",
            )
        if self.require_ac_power and not on_ac_power:
            return False, "Paused because device is on battery power (require_ac_power=true)."
        if self.max_cpu_load_ratio is not None and cpu_load_ratio > self.max_cpu_load_ratio:
            return (
                False,
                f"Yielding to user: CPU load ratio {cpu_load_ratio:.2f} exceeds cap {self.max_cpu_load_ratio:.2f}.",
            )
        return True, "active"

    def to_dict(self) -> dict[str, Any]:
        return {
            "paused": self.paused,
            "allow_seeding": self.allow_seeding,
            "allow_inference": self.allow_inference,
            "allow_lora_train": self.allow_lora_train,
            "allow_ci_verify": self.allow_ci_verify,
            "active_start_hour_utc": self.active_start_hour_utc,
            "active_end_hour_utc": self.active_end_hour_utc,
            "require_ac_power": self.require_ac_power,
            "max_cpu_load_ratio": self.max_cpu_load_ratio,
            "max_gpu_percent": self.max_gpu_percent,
            "max_upload_kbps": self.max_upload_kbps,
        }

    def save(self, path: Path) -> None:
        with file_lock(path):
            atomic_write_text(path, json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OperatorSchedulePolicy:
        return cls(
            paused=bool(data.get("paused", False)),
            allow_seeding=bool(data.get("allow_seeding", True)),
            allow_inference=bool(data.get("allow_inference", True)),
            allow_lora_train=bool(data.get("allow_lora_train", False)),
            allow_ci_verify=bool(data.get("allow_ci_verify", True)),
            active_start_hour_utc=data.get("active_start_hour_utc"),
            active_end_hour_utc=data.get("active_end_hour_utc"),
            require_ac_power=bool(data.get("require_ac_power", False)),
            max_cpu_load_ratio=None if data.get("max_cpu_load_ratio") is None else float(data["max_cpu_load_ratio"]),
            max_gpu_percent=int(data.get("max_gpu_percent", 50)),
            max_upload_kbps=None if data.get("max_upload_kbps") is None else int(data["max_upload_kbps"]),
        )

    @classmethod
    def load(cls, path: Path) -> OperatorSchedulePolicy:
        if not path.is_file():
            return cls()
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))
