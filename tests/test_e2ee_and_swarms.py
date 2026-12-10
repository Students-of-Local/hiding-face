"""Non-vacuous end-to-end tests for Hybrid Post-Quantum E2EE (X25519 + NIST FIPS 203
ML-KEM-768 + AES-256-GCM), encrypted local vaults, encrypted file/training uploads,
confidential inference requests/responses, and autonomous encrypted swarm formation
with forward-secret group-key rotation.
"""

from __future__ import annotations

import asyncio
import base64
import json
import struct
from pathlib import Path

import pytest

from hidingface import (
    CLASSICAL_KEM_ALG,
    HYBRID_PQ_KEM_ALG,
    EchoTestBackend,
    EncryptedEnvelope,
    EncryptionError,
    HybridKemKeyPair,
    InferenceClient,
    InferenceNode,
    InferenceRequest,
    KeyPair,
    LocalEncryptedVault,
    ModelMetadata,
    ModelStore,
    SwarmCoordinator,
    SwarmError,
    SwarmKind,
    SwarmMember,
    SwarmNode,
    decrypt_file_from_peer,
    encrypt_file_for_peer,
    load_policy,
    open_envelope,
    pq_kem_native_available,
    seal_envelope,
)
from hidingface.cli import main as cli_main
from hidingface.swarm import _http_get


def test_hybrid_pq_kem_aead_and_encrypted_vault_zero_plaintext_on_disk(tmp_path: Path) -> None:
    algs = [CLASSICAL_KEM_ALG]
    if pq_kem_native_available():
        algs.append(HYBRID_PQ_KEM_ALG)

    secret_trace = b"CONFIDENTIAL_REASONING_TRACE: internal_key_check_42"
    for alg in algs:
        kp = HybridKemKeyPair.generate(kem_alg=alg)
        other_kp = HybridKemKeyPair.generate(kem_alg=alg)
        env = seal_envelope(secret_trace, kp.public_key_b64, recipient_kem_alg=alg, aad=b"trace:v1")

        # Raw envelope JSON contains zero plaintext
        env_raw = json.dumps(env.to_dict())
        assert "CONFIDENTIAL_REASONING_TRACE" not in env_raw

        # Correct key + matching AAD decrypts identically
        assert open_envelope(env, kp, expected_aad=b"trace:v1") == secret_trace

        # Wrong recipient key fails closed
        with pytest.raises(EncryptionError):
            open_envelope(env, other_kp, expected_aad=b"trace:v1")

        # Swapped AAD context fails closed
        with pytest.raises(EncryptionError):
            open_envelope(env, kp, expected_aad=b"wrong:aad")

        # Bit-flipped ciphertext fails AES-256-GCM auth tag check
        ct_bytes = bytearray(base64.b64decode(env.ciphertext_b64))
        ct_bytes[0] ^= 0xFF
        tampered = EncryptedEnvelope(
            kem_alg=env.kem_alg,
            ephemeral_x25519_pub_b64=env.ephemeral_x25519_pub_b64,
            mlkem_ciphertext_b64=env.mlkem_ciphertext_b64,
            nonce_b64=env.nonce_b64,
            ciphertext_b64=base64.b64encode(bytes(ct_bytes)).decode("ascii"),
            aad_b64=env.aad_b64,
        )
        with pytest.raises(EncryptionError):
            open_envelope(tampered, kp, expected_aad=b"trace:v1")

    # Peer-encrypted uploaded training dataset / data file
    kp_peer = HybridKemKeyPair.generate()
    src_data = tmp_path / "private_train.jsonl"
    src_data.write_text('{"prompt":"SECRET_TRAINING_SAMPLE_99","completion":"safe"}\n', encoding="utf-8")
    env_file = tmp_path / "private_train.enc.json"
    info = encrypt_file_for_peer(src_data, env_file, kp_peer.public_key_b64, recipient_kem_alg=kp_peer.kem_alg, purpose="training_dataset")
    assert info["plaintext_bytes"] == src_data.stat().st_size
    assert "SECRET_TRAINING_SAMPLE_99" not in env_file.read_text(encoding="utf-8")

    out_dir = tmp_path / "decrypted"
    out_dir.mkdir()
    dec_path = decrypt_file_from_peer(env_file, kp_peer, out_dir, purpose="training_dataset")
    assert dec_path.read_text(encoding="utf-8") == src_data.read_text(encoding="utf-8")

    # LocalEncryptedVault encrypts reasoning traces and messages at rest
    vault = LocalEncryptedVault(tmp_path / "vault")
    rid = vault.put_record(
        kind="reasoning_trace",
        data={"trace": "PRIVATE_COT_STEP_1", "messages": [{"role": "user", "content": "SECRET_MSG"}]},
    )
    disk_raw = (tmp_path / "vault" / "records" / f"{rid}.enc.json").read_text(encoding="utf-8")
    assert "PRIVATE_COT_STEP_1" not in disk_raw
    assert "SECRET_MSG" not in disk_raw
    kind, recovered = vault.get_record(rid)
    assert kind == "reasoning_trace"
    assert isinstance(recovered, dict) and recovered["trace"] == "PRIVATE_COT_STEP_1"


def test_e2ee_live_inference_enforces_encryption_and_hides_prompts_files_and_traces(tmp_path: Path) -> None:
    async def _run() -> None:
        store = ModelStore(tmp_path / "store")
        pol = load_policy("trace-act-hr11301")
        w = tmp_path / "courage.gguf"
        w.write_bytes(struct.pack("<4sIQQ", b"GGUF", 3, 1, 0) + b"\x00" * 2048)
        store.pack_model(
            w,
            ModelMetadata(model_id="courage/courage-1.7b", version="1.0.0", license="MIT", origin_country="US", parameters_billions=1.7),
            policy=pol,
            signing_key=KeyPair.generate(),
        )

        node = InferenceNode(
            store=store,
            policy=pol,
            backend=EchoTestBackend(),
            require_encrypted_requests=True,
            host="127.0.0.1",
            port=0,
        )
        url = await node.start()
        try:
            client = InferenceClient()
            caps = await client.capabilities(url)
            assert caps["e2ee_supported"] is True
            assert caps["require_encrypted_requests"] is True

            req = InferenceRequest(
                model_id="courage/courage-1.7b",
                prompt="ULTRA_SECRET_USER_PROMPT",
                messages=({"role": "user", "content": "PRIVATE_CHAT_HISTORY"},),
                attachments=({"filename": "notes.txt", "content_b64": base64.b64encode(b"PRIVATE_UPLOADED_FILE").decode("ascii")},),
            )

            # 1. Plaintext request is rejected fail-closed with HTTP 426 ENCRYPTION_REQUIRED
            with pytest.raises(SwarmError, match="426"):
                await client.infer(url, req, encrypted=False)

            # 2. Hybrid PQ E2EE request succeeds and decrypts cleanly on client
            resp = await client.infer(url, req, encrypted=True)
            assert resp.encrypted is True
            assert "ULTRA_SECRET_USER_PROMPT" in resp.text

            # 3. Verify ZERO plaintext prompt, attachment, or message leaked to provider state files
            for state_file in store.state_dir.rglob("*"):
                if state_file.is_file():
                    raw = state_file.read_text(encoding="utf-8", errors="ignore")
                    assert "ULTRA_SECRET_USER_PROMPT" not in raw
                    assert "PRIVATE_CHAT_HISTORY" not in raw
                    assert "PRIVATE_UPLOADED_FILE" not in raw
        finally:
            await node.stop()

    asyncio.run(_run())


def test_autonomous_encrypted_swarm_formation_and_forward_secret_rotation(tmp_path: Path, capsys) -> None:
    store = ModelStore(tmp_path / "store")
    coord = SwarmCoordinator(store.state_dir / "swarms.json")

    founder_kp = HybridKemKeyPair.generate()
    agent2_kp = HybridKemKeyPair.generate()
    agent3_kp = HybridKemKeyPair.generate()

    sw = coord.form_swarm(
        name="courage-arsi-security-swarm",
        kind=SwarmKind.AGENT_SWARM,
        founder_id="courage-1",
        founder_kem_keypair=founder_kp,
        topic_or_model_root="a" * 64,
    )
    sid = sw["swarm_id"]
    assert sw["e2ee_protected"] is True
    assert sw["member_count"] == 1

    # Admit agent-2 and agent-3 into the encrypted swarm
    coord.join_swarm(
        sid,
        "courage-1",
        founder_kp,
        SwarmMember("courage-2", "courage_agent", agent2_kp.public_key_b64, agent2_kp.kem_alg),
    )
    coord.join_swarm(
        sid,
        "courage-1",
        founder_kp,
        SwarmMember("courage-3", "verifier", agent3_kp.public_key_b64, agent3_kp.kem_alg),
    )

    # Post encrypted reasoning trace in epoch 1
    coord.post_encrypted_message(
        sid,
        "courage-1",
        founder_kp,
        {"trace": "EPOCH1_PRIVATE_VULN_ANALYSIS", "file": "src/swarm.py"},
        kind="reasoning_trace",
    )

    # Verify zero plaintext in swarms.json on disk!
    disk_raw = (store.state_dir / "swarms.json").read_text(encoding="utf-8")
    assert "EPOCH1_PRIVATE_VULN_ANALYSIS" not in disk_raw

    # Both active agents decrypt epoch-1 trace cleanly
    msgs_a2 = coord.read_encrypted_messages(sid, "courage-2", agent2_kp)
    assert len(msgs_a2) == 1
    assert msgs_a2[0]["payload"]["trace"] == "EPOCH1_PRIVATE_VULN_ANALYSIS"

    # Remove courage-2 and rotate group key -> epoch 2 (forward secrecy!)
    new_ep = coord.remove_member_and_rotate_key(sid, "courage-1", founder_kp, "courage-2")
    assert new_ep == 2

    coord.post_encrypted_message(
        sid,
        "courage-1",
        founder_kp,
        {"trace": "EPOCH2_POST_ROTATION_SECRET"},
        kind="reasoning_trace",
    )

    # Remaining agent-3 reads BOTH epoch 1 and epoch 2; removed agent-2 CANNOT decrypt epoch 2!
    msgs_a3 = coord.read_encrypted_messages(sid, "courage-3", agent3_kp)
    assert [m["payload"]["trace"] for m in msgs_a3] == [
        "EPOCH1_PRIVATE_VULN_ANALYSIS",
        "EPOCH2_POST_ROTATION_SECRET",
    ]
    msgs_a2_after = coord.read_encrypted_messages(sid, "courage-2", agent2_kp)
    assert [m["payload"]["trace"] for m in msgs_a2_after] == ["EPOCH1_PRIVATE_VULN_ANALYSIS"]

    # CLI & live `/v1/swarms` endpoint smoke check
    assert cli_main(["--data-dir", str(tmp_path / "store"), "swarm-mesh", "list"]) == 0
    cli_swarms = json.loads(capsys.readouterr().out)
    assert len(cli_swarms["swarms"]) == 1

    async def _check_wire() -> None:
        node = SwarmNode(store=store, policy=load_policy("trace-act-hr11301"), host="127.0.0.1", port=0)
        url = await node.start()
        try:
            st, _, body = await _http_get(url, "/v1/swarms")
            assert st == 200
            data = json.loads(body)
            assert data["e2ee_protected"] is True
            assert len(data["swarms"]) == 1
        finally:
            await node.stop()

    asyncio.run(_check_wire())
