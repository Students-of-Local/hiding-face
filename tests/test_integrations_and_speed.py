"""Non-vacuous end-to-end tests for OpenAI Gateway, Model Resolver, MCP Server, Git Hooks, and Ultrafast Caching."""

from __future__ import annotations

import asyncio
import io
import json
import struct
from pathlib import Path

import pytest

from hidingface import (
    EchoTestBackend,
    HidingFaceMcpServer,
    InferenceNode,
    IntegrationError,
    KeyPair,
    LocalOpenAIGateway,
    ModelMetadata,
    ModelStore,
    ModelTrustRegistry,
    UltrafastCIRunner,
    install_git_hook,
    load_policy,
    resolve_model,
)
from hidingface.ci_mesh import _http_request


def _make_gguf_bytes(size_bytes: int) -> bytes:
    header = b"GGUF" + struct.pack("<IQQ", 3, 0, 0)
    return header + (b"\x42" * max(0, size_bytes - len(header)))


def test_openai_compatible_gateway_routes_through_e2ee_p2p_inference(tmp_path: Path) -> None:
    store = ModelStore(tmp_path / "node_data")
    policy = load_policy("trace-act-hr11301")
    gguf_file = tmp_path / "sample.gguf"
    gguf_file.write_bytes(_make_gguf_bytes(4096))
    meta = ModelMetadata(
        model_id="local/courage-1.7b",
        version="1.0.0",
        license="Apache-2.0",
        origin_country="US",
        parameters_billions=1.7,
    )
    store.pack_model(gguf_file, meta, policy=policy, chunk_size=1024)

    provider_key = KeyPair.generate()
    provider_node = InferenceNode(
        store=store,
        backend=EchoTestBackend(),
        policy=policy,
        provider_key=provider_key,
        require_encrypted_requests=True,
        port=0,
    )

    async def _run() -> None:
        provider_url = await provider_node.start()
        gateway = LocalOpenAIGateway(
            store=store,
            policy=policy,
            remote_provider_url=provider_url,
            encrypt_remote=True,
            port=0,
        )
        gw_url = await gateway.start()
        try:
            st_h, _, body_h = await _http_request("GET", gw_url, "/health")
            assert st_h == 200
            h_obj = json.loads(body_h.decode("utf-8"))
            assert h_obj["e2ee_default"] is True

            st_m, _, body_m = await _http_request("GET", gw_url, "/v1/models")
            assert st_m == 200
            m_obj = json.loads(body_m.decode("utf-8"))
            assert any(item["id"] == "local/courage-1.7b" for item in m_obj["data"])

            # Standard OpenAI chat/completions call -> transparently Hybrid PQ E2EE!
            chat_req = {
                "model": "local/courage-1.7b",
                "messages": [
                    {"role": "system", "content": "Be concise."},
                    {"role": "user", "content": "Hello via OpenAI gateway"},
                ],
                "max_tokens": 64,
            }
            st_c, _, body_c = await _http_request(
                "POST", gw_url, "/v1/chat/completions", body=json.dumps(chat_req).encode("utf-8")
            )
            assert st_c == 200
            c_obj = json.loads(body_c.decode("utf-8"))
            assert c_obj["object"] == "chat.completion"
            assert c_obj["hidingface"]["e2ee_protected"] is True
            assert "Hello via OpenAI gateway" in c_obj["choices"][0]["message"]["content"]
            assert gateway.stats["encrypted_remote_calls"] == 1

            # Standard OpenAI /v1/completions call
            comp_req = {"model": "local/courage-1.7b", "prompt": "Ping completion", "max_tokens": 32}
            st_p, _, body_p = await _http_request(
                "POST", gw_url, "/v1/completions", body=json.dumps(comp_req).encode("utf-8")
            )
            assert st_p == 200
            p_obj = json.loads(body_p.decode("utf-8"))
            assert p_obj["object"] == "text_completion"
            assert "Ping completion" in p_obj["choices"][0]["text"]
            assert gateway.stats["encrypted_remote_calls"] == 2
        finally:
            await gateway.stop()
            await provider_node.stop()

    asyncio.run(_run())


def test_resolve_model_enforces_merkle_verification_and_trust_tiers(tmp_path: Path) -> None:
    store = ModelStore(tmp_path / "store")
    policy = load_policy("trace-act-hr11301")
    # Multi-chunk file (10 chunks of 1 KiB) exercises parallel chunk packing & verification
    payload = _make_gguf_bytes(10 * 1024)
    src = tmp_path / "q4_model.gguf"
    src.write_bytes(payload)
    meta = ModelMetadata(
        model_id="community/llama-3.2-3b-q4_k_m",
        version="1.0.0",
        license="Apache-2.0",
        origin_country="US",
        parameters_billions=3.0,
    )
    manifest = store.pack_model(src, meta, policy=policy, chunk_size=1024)
    assert manifest.total_chunks == 10

    # Strict trust rejects custom untrusted before pinning
    with pytest.raises(IntegrationError):
        resolve_model(manifest.merkle_root, store=store, policy=policy, allow_untrusted_custom=False)

    # Pinning as standardized verified allows strict resolve
    trust = ModelTrustRegistry(store.state_dir / "model_trust.json")
    trust.pin_standardized_verified(manifest.merkle_root)
    resolved = resolve_model(
        "community/llama-3.2-3b-q4_k_m",
        store=store,
        policy=policy,
        output_dir=tmp_path / "assembled",
        allow_untrusted_custom=False,
    )
    assert resolved.verified is True
    assert resolved.trust_tier == "standardized_verified"
    assert resolved.primary_file.is_file()
    assert resolved.primary_file.read_bytes() == payload

    # Slashing immediately blocks resolve even when allow_untrusted_custom=True
    trust.slash_model(manifest.merkle_root, reason="compromised")
    with pytest.raises(IntegrationError):
        resolve_model(manifest.merkle_root, store=store, policy=policy, allow_untrusted_custom=True)


def test_mcp_stdio_server_jsonrpc_roundtrip(tmp_path: Path) -> None:
    store = ModelStore(tmp_path / "mcp_store")
    server = HidingFaceMcpServer(store=store, repo_root=tmp_path)

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "hidingface_policy_check",
                "arguments": {
                    "model_id": "local/open-7b",
                    "origin_country": "US",
                    "parameters_billions": 7.0,
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "hidingface_schedule", "arguments": {"action": "pause"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "hidingface_schedule", "arguments": {"action": "resume"}},
        },
    ]
    stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    stdout_buf = io.StringIO()
    rc = server.serve_stdio(stdin=stdin_buf, stdout=stdout_buf)
    assert rc == 0

    responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
    assert len(responses) == 5  # notification yields no response
    assert responses[0]["result"]["serverInfo"]["name"] == "hiding-face"
    tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
    assert "hidingface_catalog" in tool_names
    assert "hidingface_ci_run" in tool_names

    pol_payload = json.loads(responses[2]["result"]["content"][0]["text"])
    assert pol_payload["allowed"] is True
    assert pol_payload["tier"] == "open"

    paused_payload = json.loads(responses[3]["result"]["content"][0]["text"])
    assert paused_payload["paused"] is True
    resumed_payload = json.loads(responses[4]["result"]["content"][0]["text"])
    assert resumed_payload["paused"] is False


def test_install_git_hook_and_warm_cache_ci_speedup(tmp_path: Path) -> None:
    repo = tmp_path / "mini_repo"
    (repo / ".git" / "hooks").mkdir(parents=True)
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "mod.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_mod.py").write_text("def test_add():\n    assert (2 + 3) == 5\n", encoding="utf-8")

    hook_path = install_git_hook(repo, hook="pre-push", iterations=6)
    assert hook_path.is_file()
    assert "hidf ci run --repo . --iterations 6" in hook_path.read_text(encoding="utf-8")
    assert (hook_path.stat().st_mode & 0o111) != 0

    runner = UltrafastCIRunner(repo, cache_dir=tmp_path / "cas")
    cold = runner.run(amorphous_iterations=2, include_python_tests=False, include_rust_tests=False)
    warm = runner.run(amorphous_iterations=2, include_python_tests=False, include_rust_tests=False)

    assert cold.passed is True
    assert warm.passed is True
    assert cold.cache_hits == 0
    # Deterministic checks (malware_gate, non_vacuous_tests, hygiene) hit cache on warm run
    assert warm.cache_hits == 3
    # Amorphous fuzzing is NEVER cached
    amo_warm = [c for c in warm.checks if c.name == "amorphous_fuzz"][0]
    assert amo_warm.cached is False
