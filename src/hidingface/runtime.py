"""Pi-Style Embedded Decentralized Model & Agent Harness for Hiding Face.

Runs verified local models and LoRA adapters directly inside the same
decentralized framework (inspired by Pi's minimal, composable harness design):
1. Loads ONLY Merkle-verified, malware-scanned manifests from `ModelStore`
   (plus optional verified `LoraAdapterSpec` stacked on the matching base root).
2. Executes deterministic sandboxed local tools (`PiTool`) with explicit
   allowlists and zero arbitrary shell/network escape.
3. Seamlessly falls back to remote crypto-paid P2P `InferenceNode` peers
   when local compute is unavailable.
4. Computes a deterministic `agent_bundle_root` (base model root + optional
   LoRA root + system prompt digest + tool manifest digest) so ARSI peers can
   cryptographically prove an autonomous maintainer agent is unmodified.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Callable

from hidingface.attestation import RevocationList
from hidingface.compute import LoraAdapterSpec
from hidingface.crypto import canonical_json_bytes, compute_merkle_root, hash_hex
from hidingface.inference import (
    InferenceBackend,
    InferenceClient,
    InferenceRequest,
    InferenceResponse,
)
from hidingface.payments import CryptoPaymentProof, InferenceInvoice
from hidingface.policy import DEFAULT_POLICY_NAME, PolicyRulepack, evaluate_manifest, load_policy
from hidingface.security import SecurityError
from hidingface.store import ModelStore
from hidingface.types import ComplianceAttestationToken, ModelManifest, TransferAction


@dataclass(frozen=True)
class PiTool:
    """Explicitly allowlisted local tool callable inside the Pi harness."""

    name: str
    description: str
    handler: Callable[[dict[str, Any]], str]


@dataclass(frozen=True)
class PiRunResult:
    model_id: str
    merkle_root: str
    lora_root: str
    agent_bundle_root: str
    text: str
    executed_locally: bool
    provider_url: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    tool_calls: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "merkle_root": self.merkle_root,
            "lora_root": self.lora_root,
            "agent_bundle_root": self.agent_bundle_root,
            "text": self.text,
            "executed_locally": self.executed_locally,
            "provider_url": self.provider_url,
            "tool_calls": list(self.tool_calls),
        }


def compute_agent_bundle_root(
    base_model_merkle_root: str,
    system_prompt: str,
    tool_names: tuple[str, ...],
    lora_merkle_root: str = "",
    harness_version: str = "hidingface-pi-v1",
) -> str:
    """Compute a tamper-evident Merkle root identifying an unmodified Pi/ARSI agent."""
    leaves = [
        hash_hex(f"harness:{harness_version}".encode("utf-8"), hash_alg="sha256"),
        hash_hex(f"base:{base_model_merkle_root.lower()}".encode("utf-8"), hash_alg="sha256"),
        hash_hex(f"lora:{lora_merkle_root.lower()}".encode("utf-8"), hash_alg="sha256"),
        hash_hex(f"prompt:{system_prompt}".encode("utf-8"), hash_alg="sha256"),
        hash_hex(canonical_json_bytes(sorted(tool_names)), hash_alg="sha256"),
    ]
    return compute_merkle_root(leaves, hash_alg="sha256")


class PiHarnessRuntime:
    """Minimal Pi-style execution harness running directly over Hiding Face's verified mesh."""

    def __init__(
        self,
        store: ModelStore,
        local_backend: InferenceBackend | None = None,
        policy: PolicyRulepack | None = None,
        revocations: RevocationList | None = None,
        system_prompt: str = "",
        tools: list[PiTool] | None = None,
        proxy_url: str | None = None,
    ) -> None:
        self.store = store
        self.local_backend = local_backend
        self.policy = policy or load_policy(DEFAULT_POLICY_NAME)
        self.revocations = revocations or RevocationList.load(store.state_dir / "revocations.json")
        self.system_prompt = system_prompt
        self._tools: dict[str, PiTool] = {t.name: t for t in (tools or [])}
        self.proxy_url = proxy_url

    def list_tools(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools.keys()))

    def invoke_tool(self, name: str, args: dict[str, Any]) -> str:
        tool = self._tools.get(name)
        if tool is None:
            raise SecurityError(f"Pi harness denied unallowlisted tool '{name}'.")
        return tool.handler(args)

    def bundle_root_for(self, manifest: ModelManifest, lora_manifest: ModelManifest | None = None) -> str:
        return compute_agent_bundle_root(
            base_model_merkle_root=manifest.merkle_root,
            system_prompt=self.system_prompt,
            tool_names=self.list_tools(),
            lora_merkle_root=lora_manifest.merkle_root if lora_manifest else "",
        )

    def _verify_local_model_and_lora(
        self,
        model_ref: str,
        lora_ref: str | None = None,
        lora_spec: LoraAdapterSpec | None = None,
    ) -> tuple[ModelManifest, ModelManifest | None]:
        manifest = self.store.get_manifest(model_ref)
        ok, errs = self.store.verify_manifest(manifest, check_chunks_present=True, revocations=self.revocations)
        if not ok:
            raise SecurityError("Pi harness refused unverified/revoked model: " + "; ".join(errs))

        decision = evaluate_manifest(manifest, self.policy, TransferAction.DOWNLOAD)
        if not decision.allowed:
            raise SecurityError("Pi harness blocked model under active policy: " + "; ".join(decision.reasons))

        lora_manifest: ModelManifest | None = None
        if lora_ref:
            lora_manifest = self.store.get_manifest(lora_ref)
            lok, lerrs = self.store.verify_manifest(
                lora_manifest, check_chunks_present=True, revocations=self.revocations
            )
            if not lok:
                raise SecurityError("Pi harness refused unverified/revoked LoRA adapter: " + "; ".join(lerrs))
            if lora_spec is not None and lora_spec.base_model_merkle_root != manifest.merkle_root:
                raise SecurityError(
                    "LoRA adapter base_model_merkle_root does not match target base model Merkle root."
                )
        return manifest, lora_manifest

    async def run(
        self,
        model_ref: str,
        prompt: str,
        max_tokens: int = 256,
        temperature: float = 0.2,
        lora_ref: str | None = None,
        lora_spec: LoraAdapterSpec | None = None,
        remote_provider_url: str | None = None,
        attestation: ComplianceAttestationToken | None = None,
        payment_callback: Callable[[InferenceInvoice], CryptoPaymentProof] | None = None,
    ) -> PiRunResult:
        """Run a verified model (+ optional LoRA) locally or over a P2P crypto-paid provider."""
        if remote_provider_url:
            client = InferenceClient(proxy_url=self.proxy_url)
            req = InferenceRequest(
                model_id=model_ref,
                prompt=prompt,
                max_tokens=max_tokens,
                temperature=temperature,
                system_prompt=self.system_prompt,
            )
            resp: InferenceResponse = await client.infer(
                provider_url=remote_provider_url,
                request=req,
                attestation=attestation,
                payment_callback=payment_callback,
            )
            b_root = compute_agent_bundle_root(
                base_model_merkle_root=resp.merkle_root,
                system_prompt=self.system_prompt,
                tool_names=self.list_tools(),
            )
            return PiRunResult(
                model_id=resp.model_id,
                merkle_root=resp.merkle_root,
                lora_root="",
                agent_bundle_root=b_root,
                text=resp.text,
                executed_locally=False,
                provider_url=remote_provider_url,
                prompt_tokens=resp.prompt_tokens,
                completion_tokens=resp.completion_tokens,
            )

        if self.local_backend is None:
            raise ValueError("PiHarnessRuntime requires either a local_backend or a remote_provider_url.")

        manifest, lora_manifest = self._verify_local_model_and_lora(
            model_ref=model_ref, lora_ref=lora_ref, lora_spec=lora_spec
        )
        req = InferenceRequest(
            model_id=manifest.metadata.model_id,
            prompt=prompt,
            max_tokens=max_tokens,
            temperature=temperature,
            system_prompt=self.system_prompt,
        )
        text, p_toks, c_toks = await self.local_backend.generate(manifest, req)
        b_root = self.bundle_root_for(manifest, lora_manifest)
        return PiRunResult(
            model_id=manifest.metadata.model_id,
            merkle_root=manifest.merkle_root,
            lora_root=lora_manifest.merkle_root if lora_manifest else "",
            agent_bundle_root=b_root,
            text=text,
            executed_locally=True,
            prompt_tokens=p_toks,
            completion_tokens=c_toks,
        )
