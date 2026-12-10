"""Universal Integrations for Hiding Face.

Drop-in adapters so ANY existing AI app, SDK, IDE, agent harness, or Git repo
can use Hiding Face's Merkle-verified models, Hybrid Post-Quantum E2EE P2P
inference, and decentralized CI with zero boilerplate:

1. **OpenAI-Compatible Local Privacy Gateway (`LocalOpenAIGateway`):**
   Serves `GET /health`, `GET /v1/models`, `POST /v1/chat/completions`, and
   `POST /v1/completions` on `127.0.0.1` so OpenAI SDK, Cursor, Continue,
   OpenWebUI, LangChain, CrewAI, Pi, and OMP just set
   `OPENAI_BASE_URL=http://127.0.0.1:8787/v1` and transparently route through
   Hybrid PQ E2EE P2P inference (`x25519+ml-kem-768`) or verified local models.

2. **Drop-In Verified Model Resolver (`resolve_model`):**
   Safe local replacement for `snapshot_download()` / `from_pretrained()` paths:
   verifies compliance policy, publisher signature, Merkle root, chunks, and
   model trust tier before assembling and returning a local path for PyTorch,
   llama.cpp, vLLM, Ollama, or MLX.

3. **Native Model Context Protocol (MCP) Stdio Server (`HidingFaceMcpServer`):**
   Zero-dependency JSON-RPC 2.0 MCP server (`initialize`, `tools/list`,
   `tools/call`) so AI agents and IDEs plug directly into Hiding Face.

4. **Git Hook Installer (`install_git_hook`):**
   Installs a fast local pre-push / pre-commit hook running `hidf ci run`.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, TextIO

from hidingface._io import atomic_write_text
from hidingface.catalog import ModelTrustRegistry, ModelTrustTier, auto_group_manifests
from hidingface.ci import UltrafastCIRunner
from hidingface.compute import OperatorSchedulePolicy
from hidingface.inference import (
    EchoTestBackend,
    InferenceBackend,
    InferenceClient,
    InferenceRequest,
)
from hidingface.payments import CryptoPaymentProof, InferenceInvoice
from hidingface.policy import DEFAULT_POLICY_NAME, PolicyRulepack, evaluate_manifest, load_policy
from hidingface.runtime import PiHarnessRuntime
from hidingface.security import SecurityError
from hidingface.store import ModelStore
from hidingface.swarms import SwarmCoordinator
from hidingface.types import ComplianceAttestationToken, ModelMetadata, TransferAction

MAX_GATEWAY_HEADER_BYTES = 32 * 1024
MAX_GATEWAY_BODY_BYTES = 16 * 1024 * 1024


class IntegrationError(ValueError):
    """Raised fail-closed when an integration adapter, resolver, or gateway check fails."""


@dataclass(frozen=True)
class ResolvedModel:
    model_id: str
    merkle_root: str
    local_dir: Path
    primary_file: Path
    trust_tier: str
    verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "merkle_root": self.merkle_root,
            "local_dir": str(self.local_dir),
            "primary_file": str(self.primary_file),
            "trust_tier": self.trust_tier,
            "verified": self.verified,
        }


def resolve_model(
    ref: str,
    store: ModelStore | None = None,
    policy: PolicyRulepack | None = None,
    output_dir: Path | None = None,
    allow_untrusted_custom: bool = True,
) -> ResolvedModel:
    """Drop-in verified local model resolver for PyTorch, llama.cpp, Ollama, vLLM, and MLX.

    Verifies compliance policy, manifest integrity, publisher signature, Merkle root,
    chunk hashes, and trust tier (blocking slashed models and optionally quarantining
    untrusted custom models) before assembling to `output_dir` and returning paths.
    """
    st = store or ModelStore()
    pol = policy or load_policy(DEFAULT_POLICY_NAME)
    manifest = st.get_manifest(ref)

    decision = evaluate_manifest(manifest, pol, TransferAction.DOWNLOAD)
    if not decision.allowed:
        raise IntegrationError(f"Policy '{pol.policy_id}' blocked model '{ref}': {'; '.join(decision.reasons)}")

    trust = ModelTrustRegistry(st.state_dir / "model_trust.json")
    rec = trust.get_record(manifest.merkle_root)
    tier = rec.tier if rec is not None else ModelTrustTier.UNTRUSTED_CUSTOM
    if tier == ModelTrustTier.QUARANTINED_SLASHED:
        raise IntegrationError(f"Refusing to resolve slashed/quarantined model '{manifest.metadata.model_id}'.")
    if not allow_untrusted_custom and tier == ModelTrustTier.UNTRUSTED_CUSTOM:
        raise IntegrationError(
            f"Model '{manifest.metadata.model_id}' is '{tier.value}' (set allow_untrusted_custom=True or pin/verify it first)."
        )

    ok, errors = st.verify_manifest(manifest, check_chunks_present=True)
    if not ok:
        raise IntegrationError(f"Model '{ref}' failed Merkle verification: {'; '.join(errors)}")

    dest_dir = (output_dir or (st.models_dir / manifest.merkle_root[:16])).expanduser().resolve()
    assembled_root = st.assemble_model(manifest, dest_dir)
    written = [assembled_root / entry.path for entry in manifest.files if (assembled_root / entry.path).is_file()]
    if not written:
        raise IntegrationError(f"Model '{ref}' produced no assembled files.")

    # Pick the largest weight artifact (.gguf / .safetensors / .onnx) as primary_file
    primary = max(written, key=lambda p: p.stat().st_size if p.is_file() else 0)
    return ResolvedModel(
        model_id=manifest.metadata.model_id,
        merkle_root=manifest.merkle_root,
        local_dir=assembled_root,
        primary_file=primary,
        trust_tier=tier.value,
        verified=True,
    )


class LocalOpenAIGateway:
    """Drop-in OpenAI-compatible HTTP gateway backed by Hiding Face E2EE P2P & local models.

    Point any OpenAI-compatible tool (`OPENAI_BASE_URL=http://127.0.0.1:8787/v1`)
    here to transparently run prompts over Hiding Face's Hybrid Post-Quantum
    E2EE (`x25519+ml-kem-768`) P2P inference mesh or verified local runtime.
    """

    def __init__(
        self,
        store: ModelStore,
        policy: PolicyRulepack | None = None,
        remote_provider_url: str | None = None,
        local_backend: InferenceBackend | None = None,
        encrypt_remote: bool = True,
        proxy_url: str | None = None,
        attestation: ComplianceAttestationToken | None = None,
        payment_callback: Callable[[InferenceInvoice], CryptoPaymentProof] | None = None,
        host: str = "127.0.0.1",
        port: int = 8787,
    ) -> None:
        self.store = store
        self.policy = policy or load_policy(DEFAULT_POLICY_NAME)
        self.remote_provider_url = remote_provider_url
        self.local_backend = local_backend or EchoTestBackend()
        self.encrypt_remote = encrypt_remote
        self.proxy_url = proxy_url
        self.attestation = attestation
        self.payment_callback = payment_callback
        self.host = host
        self.port = port
        self._server: asyncio.AbstractServer | None = None
        self.stats = {
            "chat_completions": 0,
            "completions": 0,
            "encrypted_remote_calls": 0,
            "local_calls": 0,
        }

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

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

    async def _send_json(self, writer: asyncio.StreamWriter, status: int, reason: str, obj: Any) -> None:
        body = json.dumps(obj, sort_keys=True).encode("utf-8")
        hdr = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "X-HidingFace-Gateway: openai-compat-v1\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(hdr + body)
        await writer.drain()

    async def _execute_inference(
        self,
        model_id: str,
        prompt: str,
        messages: tuple[dict[str, str], ...],
        system_prompt: str,
        max_tokens: int,
        temperature: float,
    ) -> tuple[str, int, int, str, bool]:
        if self.remote_provider_url:
            client = InferenceClient(proxy_url=self.proxy_url)
            req = InferenceRequest(
                model_id=model_id,
                prompt=prompt,
                messages=messages,
                max_tokens=max_tokens,
                temperature=temperature,
                system_prompt=system_prompt,
            )
            resp = await client.infer(
                provider_url=self.remote_provider_url,
                request=req,
                attestation=self.attestation,
                payment_callback=self.payment_callback,
                encrypted=self.encrypt_remote,
            )
            if self.encrypt_remote:
                self.stats["encrypted_remote_calls"] += 1
            return resp.text, resp.prompt_tokens, resp.completion_tokens, resp.reasoning_trace, self.encrypt_remote

        # Verified local execution via embedded PiHarnessRuntime
        rt = PiHarnessRuntime(
            store=self.store,
            local_backend=self.local_backend,
            policy=self.policy,
            system_prompt=system_prompt,
            proxy_url=self.proxy_url,
        )
        res = await rt.run(
            model_ref=model_id,
            prompt=prompt,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        self.stats["local_calls"] += 1
        return res.text, res.prompt_tokens, res.completion_tokens, "", False

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            if len(raw) > MAX_GATEWAY_HEADER_BYTES:
                await self._send_json(writer, 431, "Headers Too Large", {"error": {"message": "Headers too large"}})
                return
            lines = raw[:-4].decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) < 2:
                await self._send_json(writer, 400, "Bad Request", {"error": {"message": "Malformed HTTP request"}})
                return
            method, path = parts[0].upper(), parts[1].split("?", 1)[0]
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            body = b""
            if method == "POST":
                cl_str = headers.get("content-length", "").strip()
                if not cl_str.isdigit():
                    await self._send_json(writer, 411, "Length Required", {"error": {"message": "Content-Length required"}})
                    return
                cl = int(cl_str)
                if cl > MAX_GATEWAY_BODY_BYTES:
                    await self._send_json(writer, 413, "Payload Too Large", {"error": {"message": "Body too large"}})
                    return
                if cl > 0:
                    body = await asyncio.wait_for(reader.readexactly(cl), timeout=15.0)

            if method == "GET" and path == "/health":
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {
                        "status": "ok",
                        "gateway": "hidingface-openai-compat",
                        "remote_provider_url": self.remote_provider_url,
                        "e2ee_default": self.encrypt_remote,
                        "zero_pii_logging": True,
                    },
                )
                return

            if method == "GET" and path == "/v1/models":
                models_data = [
                    {
                        "id": m.metadata.model_id,
                        "object": "model",
                        "created": m.created_at,
                        "owned_by": "hiding-face-local",
                        "merkle_root": m.merkle_root,
                    }
                    for m in self.store.list_manifests()
                ]
                await self._send_json(writer, 200, "OK", {"object": "list", "data": models_data})
                return

            if method == "POST" and path in ("/v1/chat/completions", "/v1/completions"):
                try:
                    req_obj = json.loads(body.decode("utf-8"))
                except Exception:
                    await self._send_json(writer, 400, "Bad Request", {"error": {"message": "Invalid JSON"}})
                    return

                model_id = str(req_obj.get("model", "")).strip()
                if not model_id:
                    await self._send_json(writer, 400, "Bad Request", {"error": {"message": "Missing 'model' field"}})
                    return
                max_tokens = int(req_obj.get("max_tokens", 256))
                temperature = float(req_obj.get("temperature", 0.2))

                system_prompt = ""
                messages_tuple: tuple[dict[str, str], ...] = ()
                if path == "/v1/chat/completions":
                    raw_msgs = req_obj.get("messages", [])
                    if not isinstance(raw_msgs, list) or not raw_msgs:
                        await self._send_json(writer, 400, "Bad Request", {"error": {"message": "Missing 'messages' list"}})
                        return
                    cleaned: list[dict[str, str]] = []
                    prompt_parts: list[str] = []
                    for m in raw_msgs:
                        role = str(m.get("role", "user"))
                        content = str(m.get("content", ""))
                        cleaned.append({"role": role, "content": content})
                        if role == "system" and not system_prompt:
                            system_prompt = content
                        elif role == "user":
                            prompt_parts.append(content)
                    messages_tuple = tuple(cleaned)
                    prompt = prompt_parts[-1] if prompt_parts else cleaned[-1]["content"]
                else:
                    prompt = str(req_obj.get("prompt", ""))
                    if not prompt:
                        await self._send_json(writer, 400, "Bad Request", {"error": {"message": "Missing 'prompt' field"}})
                        return

                try:
                    text, pt_toks, ct_toks, reasoning, used_e2ee = await self._execute_inference(
                        model_id=model_id,
                        prompt=prompt,
                        messages=messages_tuple,
                        system_prompt=system_prompt,
                        max_tokens=max_tokens,
                        temperature=temperature,
                    )
                except Exception as exc:
                    await self._send_json(writer, 502, "Bad Gateway", {"error": {"message": str(exc)}})
                    return

                now = int(time.time())
                req_id = f"hfcmpl-{secrets.token_hex(8)}"
                if path == "/v1/chat/completions":
                    self.stats["chat_completions"] += 1
                    msg_obj: dict[str, Any] = {"role": "assistant", "content": text}
                    if reasoning:
                        msg_obj["reasoning_content"] = reasoning
                    await self._send_json(
                        writer,
                        200,
                        "OK",
                        {
                            "id": req_id,
                            "object": "chat.completion",
                            "created": now,
                            "model": model_id,
                            "choices": [{"index": 0, "message": msg_obj, "finish_reason": "stop"}],
                            "usage": {
                                "prompt_tokens": pt_toks,
                                "completion_tokens": ct_toks,
                                "total_tokens": pt_toks + ct_toks,
                            },
                            "hidingface": {"e2ee_protected": used_e2ee, "zero_pii_logging": True},
                        },
                    )
                else:
                    self.stats["completions"] += 1
                    await self._send_json(
                        writer,
                        200,
                        "OK",
                        {
                            "id": req_id,
                            "object": "text_completion",
                            "created": now,
                            "model": model_id,
                            "choices": [{"index": 0, "text": text, "finish_reason": "stop"}],
                            "usage": {
                                "prompt_tokens": pt_toks,
                                "completion_tokens": ct_toks,
                                "total_tokens": pt_toks + ct_toks,
                            },
                            "hidingface": {"e2ee_protected": used_e2ee, "zero_pii_logging": True},
                        },
                    )
                return

            await self._send_json(writer, 404, "Not Found", {"error": {"message": f"Unknown route '{path}'"}})
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class HidingFaceMcpServer:
    """Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.

    Lets any MCP-compatible AI agent or IDE (Antigravity, T3 Code, Claude
    Desktop, Cursor, Pi, OMP) inspect models, check policies, verify Merkle
    roots, control opportunistic schedules, list E2EE swarms, and run
    ultrafast decentralized CI natively.
    """

    PROTOCOL_VERSION = "2024-11-05"

    def __init__(self, store: ModelStore | None = None, repo_root: Path | None = None) -> None:
        self.store = store or ModelStore()
        self.repo_root = (repo_root or Path.cwd()).expanduser().resolve()

    def tool_definitions(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "hidingface_catalog",
                "description": "List locally stored models auto-grouped by family/quant and sectioned by trust tier (verified vs untrusted custom).",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            },
            {
                "name": "hidingface_verify_model",
                "description": "Cryptographically verify a local model manifest signature, Merkle root, and chunk hashes.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"ref": {"type": "string", "description": "Model ID or Merkle root"}},
                    "required": ["ref"],
                },
            },
            {
                "name": "hidingface_policy_check",
                "description": "Evaluate model metadata against TRACE Act, EU AI Act, or composed policy rulepacks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "model_id": {"type": "string"},
                        "origin_country": {"type": "string"},
                        "parameters_billions": {"type": "number"},
                        "policy": {"type": "string", "default": DEFAULT_POLICY_NAME},
                    },
                    "required": ["model_id", "origin_country", "parameters_billions"],
                },
            },
            {
                "name": "hidingface_schedule",
                "description": "Inspect, pause, or resume opportunistic local device seeding/inference/training/CI participation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"action": {"type": "string", "enum": ["show", "pause", "resume"], "default": "show"}},
                },
            },
            {
                "name": "hidingface_swarms",
                "description": "List locally tracked E2EE seed, inference, and agent swarms.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            },
            {
                "name": "hidingface_ci_run",
                "description": "Run Hiding Face's ultrafast decentralized CI Stage 0 malware gate, non-vacuous test AST audit, hygiene, and amorphous fuzzing.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "iterations": {"type": "integer", "default": 4},
                        "include_python_tests": {"type": "boolean", "default": False},
                    },
                },
            },
        ]

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "hidingface_catalog":
            trust = ModelTrustRegistry(self.store.state_dir / "model_trust.json")
            return auto_group_manifests(self.store.list_manifests(), trust)

        if name == "hidingface_verify_model":
            ref = str(arguments["ref"])
            manifest = self.store.get_manifest(ref)
            ok, errs = self.store.verify_manifest(manifest, check_chunks_present=True)
            return {
                "valid": ok,
                "model_id": manifest.metadata.model_id,
                "merkle_root": manifest.merkle_root,
                "errors": errs,
            }

        if name == "hidingface_policy_check":
            pol = load_policy(str(arguments.get("policy", DEFAULT_POLICY_NAME)))
            meta = ModelMetadata(
                model_id=str(arguments["model_id"]),
                version="1.0.0",
                license="Apache-2.0",
                origin_country=str(arguments["origin_country"]),
                parameters_billions=float(arguments["parameters_billions"]),
            )
            from hidingface.policy import evaluate_metadata

            dec = evaluate_metadata(meta, pol, TransferAction.DOWNLOAD)
            return {
                "policy_id": pol.policy_id,
                "tier": dec.tier.value,
                "allowed": dec.allowed,
                "attestation_required": dec.attestation_required,
                "reasons": list(dec.reasons),
            }

        if name == "hidingface_schedule":
            sched_path = self.store.state_dir / "schedule.json"
            cur = OperatorSchedulePolicy.load(sched_path)
            action = str(arguments.get("action", "show")).lower()
            if action == "pause":
                cur = OperatorSchedulePolicy(**{**cur.to_dict(), "paused": True})
                cur.save(sched_path)
            elif action == "resume":
                cur = OperatorSchedulePolicy(**{**cur.to_dict(), "paused": False})
                cur.save(sched_path)
            return cur.to_dict()

        if name == "hidingface_swarms":
            coord = SwarmCoordinator(self.store.state_dir / "swarms.json")
            return {"swarms": coord.list_swarms(), "e2ee_protected": True}

        if name == "hidingface_ci_run":
            iters = max(1, min(32, int(arguments.get("iterations", 4))))
            inc_py = bool(arguments.get("include_python_tests", False))
            runner = UltrafastCIRunner(self.repo_root, cache_dir=self.store.state_dir / "ci_cas")
            rep = runner.run(
                amorphous_iterations=iters,
                include_python_tests=inc_py,
                include_rust_tests=False,
            )
            return rep.to_dict()

        raise IntegrationError(f"Unknown MCP tool '{name}'.")

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 MCP message and return response dict (or None for notifications)."""
        method = str(req.get("method", ""))
        req_id = req.get("id")
        params = req.get("params") or {}

        if method == "notifications/initialized" or req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": self.PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "hiding-face", "version": "0.8.0"},
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.tool_definitions()},
            }

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            tool_args = params.get("arguments") or {}
            try:
                out = self._call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(out, indent=2, sort_keys=True)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"error: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                out.write(json.dumps(err) + "\n")
                out.flush()
                continue
            resp = self.handle_request(msg)
            if resp is not None:
                out.write(json.dumps(resp) + "\n")
                out.flush()
        return 0


def install_git_hook(repo_root: Path, hook: str = "pre-push", iterations: int = 8) -> Path:
    """Install a local Git hook running Hiding Face's ultrafast decentralized CI gate."""
    if hook not in ("pre-push", "pre-commit"):
        raise SecurityError(f"Unsupported git hook '{hook}': choose 'pre-push' or 'pre-commit'.")
    git_dir = repo_root.expanduser().resolve() / ".git"
    if not git_dir.is_dir():
        raise IntegrationError(f"'{repo_root}' is not a Git repository (missing .git directory).")
    hook_path = git_dir / "hooks" / hook
    script = (
        "#!/usr/bin/env sh\n"
        "set -eu\n"
        "# Installed by Hiding Face (hidf hooks install)\n"
        f"exec hidf ci run --repo . --iterations {max(1, int(iterations))}\n"
    )
    atomic_write_text(hook_path, script)
    hook_path.chmod(0o755)
    return hook_path
