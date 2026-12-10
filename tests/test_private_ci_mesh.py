"""End-to-end live network tests for Private E2EE Decentralized CI, P2P VCS Sync, and Blind Swarm Relay."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from hidingface import (
    GENESIS_PARENT,
    GovernanceState,
    HidingFaceVCS,
    HybridKemKeyPair,
    KeyIdentity,
    KeyPair,
    ModelStore,
    OperatorSchedulePolicy,
    PrivateCIMeshClient,
    PrivateCIVerifier,
    SwarmCoordinator,
    SwarmKind,
    SwarmMember,
    SwarmNode,
    build_commit,
    load_policy,
    post_quantum_native_available,
    seal_json,
    sign_ci_attestation,
    sync_vcs_from_peers,
)
from hidingface.ci_mesh import CI_JOB_AAD, _http_request


def test_private_e2ee_ci_mesh_quorum_merge_and_zero_plaintext_wire(tmp_path: Path) -> None:
    sig_alg = "ed25519+ml-dsa-65" if post_quantum_native_available() else "ed25519"
    m1 = KeyPair.generate(sig_alg)
    m2 = KeyPair.generate(sig_alg)
    v1_key = KeyPair.generate(sig_alg)
    v2_key = KeyPair.generate(sig_alg)

    gov = GovernanceState(
        quorum_threshold=2,
        ci_quorum_threshold=2,
        maintainers={
            "m1": KeyIdentity("m1", m1.public_key_b64, sig_alg),
            "m2": KeyIdentity("m2", m2.public_key_b64, sig_alg),
        },
        ci_verifiers={
            "ci-peer-1": KeyIdentity("ci-peer-1", v1_key.public_key_b64, sig_alg),
            "ci-peer-2": KeyIdentity("ci-peer-2", v2_key.public_key_b64, sig_alg),
        },
    )

    vcs = HidingFaceVCS(tmp_path / "local_vcs")
    vcs.init_repo(gov)
    genesis_files = {"src/app.py": b"def version():\n    return 1\n"}
    genesis = build_commit(genesis_files, GENESIS_PARENT, "m1", "genesis")
    genesis = genesis.with_maintainer_signature("m1", m1).with_maintainer_signature("m2", m2)
    genesis_head = vcs.apply_commit(genesis, genesis_files)

    # Set up 2 independent live E2EE CI verifier nodes
    store1 = ModelStore(tmp_path / "peer1_data")
    store2 = ModelStore(tmp_path / "peer2_data")
    sched1 = store1.state_dir / "schedule.json"
    sched2 = store2.state_dir / "schedule.json"
    ver1 = PrivateCIVerifier("ci-peer-1", v1_key, schedule_path=sched1)
    ver2 = PrivateCIVerifier("ci-peer-2", v2_key, schedule_path=sched2)
    policy = load_policy("trace-act-hr11301")

    node1 = SwarmNode(store=store1, policy=policy, ci_verifier=ver1, port=0)
    node2 = SwarmNode(store=store2, policy=policy, ci_verifier=ver2, port=0)

    async def _run() -> None:
        url1 = await node1.start()
        url2 = await node2.start()
        try:
            # 1. Capabilities advertise private decentralized CI, P2P VCS sync, and blind relay
            st_cap, _, body_cap = await _http_request("GET", url1, "/v1/capabilities")
            assert st_cap == 200
            cap = json.loads(body_cap.decode("utf-8"))
            assert cap["private_decentralized_ci"] is True
            assert cap["p2p_vcs_sync"] is True
            assert cap["blind_swarm_relay"] is True
            assert len(cap["kem_algorithms"]) >= 1

            # 2. Plaintext CI submission fails closed with 426 ENCRYPTION_REQUIRED
            st_plain, _, body_plain = await _http_request(
                "POST",
                url1,
                "/v1/ci/verify",
                body=json.dumps({"commit_hash": genesis_head, "files": {}}).encode("utf-8"),
            )
            assert st_plain == 426
            assert json.loads(body_plain.decode("utf-8"))["error"] == "ENCRYPTION_REQUIRED"

            # 3. Tampered ciphertext fails closed with 400 CI_VERIFICATION_REJECTED
            bad_env = seal_json(
                {"hello": "tampered"},
                recipient_public_key_b64=ver1.kem_keypair.public_key_b64,
                recipient_kem_alg=ver1.kem_keypair.kem_alg,
                aad=CI_JOB_AAD,
            ).to_dict()
            bad_env["ciphertext_b64"] = base64.b64encode(b"\x00" * 32).decode("ascii")
            st_tamper, _, _ = await _http_request(
                "POST",
                url1,
                "/v1/ci/verify",
                body=json.dumps({"encrypted": True, "envelope": bad_env}).encode("utf-8"),
                headers={"X-HidingFace-Encrypted": "1"},
            )
            assert st_tamper == 400

            # 4. Valid private E2EE candidate commit fans out to 2-of-2 peers and auto-merges
            private_code_marker = "private-kernel-comment-for-ci-test"
            v2_files = {
                "src/app.py": f"# {private_code_marker}\ndef version():\n    return 2\n".encode("utf-8"),
                "tests/test_app.py": b"def test_version():\n    assert (1 + 1) == 2\n",
            }
            c2 = build_commit(v2_files, genesis_head, "m1", "private optimization v2")
            c2 = c2.with_maintainer_signature("m1", m1).with_maintainer_signature("m2", m2)

            # Confirm sealed job envelope never leaks plaintext code onto the wire
            sealed_check = seal_json(
                {"files_b64": {"src/app.py": base64.b64encode(v2_files["src/app.py"]).decode("ascii")}},
                recipient_public_key_b64=ver1.kem_keypair.public_key_b64,
                recipient_kem_alg=ver1.kem_keypair.kem_alg,
                aad=CI_JOB_AAD,
            )
            assert private_code_marker not in json.dumps(sealed_check.to_dict())

            client = PrivateCIMeshClient()
            merge_res = await client.collect_quorum_and_merge(
                vcs=vcs,
                commit=c2,
                files=v2_files,
                peer_urls=[url1, url2],
                amorphous_iterations=2,
                run_python_tests=False,
                run_rust_tests=False,
            )
            assert merge_res.merged is True
            assert merge_res.valid_attestations == 2
            assert merge_res.new_head == c2.commit_hash
            assert vcs.head == c2.commit_hash
            assert ver1.stats["jobs_passed"] == 1
            assert ver2.stats["jobs_passed"] == 1

            # 5. Vacuous test commit is rejected remotely by E2EE CI verifiers
            vacuous_files = {
                "src/app.py": b"def version():\n    return 3\n",
                "tests/test_fake.py": b"def test_vacuous():\n    assert True\n",
            }
            c_vac = build_commit(vacuous_files, vcs.head, "m1", "vacuous test attempt")
            c_vac = c_vac.with_maintainer_signature("m1", m1).with_maintainer_signature("m2", m2)
            vac_res = await client.collect_quorum_and_merge(
                vcs=vcs,
                commit=c_vac,
                files=vacuous_files,
                peer_urls=[url1, url2],
                amorphous_iterations=2,
            )
            assert vac_res.merged is False
            assert vac_res.valid_attestations == 0

            # 6. Operator pause on peer 2 returns 503 NODE_PAUSED and blocks 2-of-2 quorum
            OperatorSchedulePolicy(paused=True).save(sched2)
            v3_files = {
                "src/app.py": b"def version():\n    return 3\n",
                "tests/test_app.py": b"def test_v3():\n    assert (2 + 1) == 3\n",
            }
            c3 = build_commit(v3_files, vcs.head, "m1", "v3 while peer2 paused")
            c3 = c3.with_maintainer_signature("m1", m1).with_maintainer_signature("m2", m2)
            paused_res = await client.collect_quorum_and_merge(
                vcs=vcs,
                commit=c3,
                files=v3_files,
                peer_urls=[url1, url2],
                amorphous_iterations=2,
            )
            assert paused_res.merged is False
            assert paused_res.valid_attestations == 1
            assert any("503" in r.error or "NODE_PAUSED" in r.error for r in paused_res.peer_results)
        finally:
            await node1.stop()
            await node2.stop()

    asyncio.run(_run())


def test_githubless_p2p_vcs_sync_verifies_full_chain_locally(tmp_path: Path) -> None:
    sig_alg = "ed25519+ml-dsa-65" if post_quantum_native_available() else "ed25519"
    m1 = KeyPair.generate(sig_alg)
    m2 = KeyPair.generate(sig_alg)
    m3 = KeyPair.generate(sig_alg)
    v1 = KeyPair.generate(sig_alg)

    genesis_gov = GovernanceState(
        quorum_threshold=2,
        ci_quorum_threshold=1,
        maintainers={
            "m1": KeyIdentity("m1", m1.public_key_b64, sig_alg),
            "m2": KeyIdentity("m2", m2.public_key_b64, sig_alg),
        },
        ci_verifiers={"ci-1": KeyIdentity("ci-1", v1.public_key_b64, sig_alg)},
    )

    seed_store = ModelStore(tmp_path / "seed_peer")
    seed_vcs = HidingFaceVCS(seed_store.state_dir / "vcs")
    seed_vcs.init_repo(genesis_gov)

    f1 = {"src/core.py": b"VALUE = 1\n"}
    c1 = build_commit(f1, GENESIS_PARENT, "m1", "genesis")
    c1 = c1.with_maintainer_signature("m1", m1).with_maintainer_signature("m2", m2)
    h1 = seed_vcs.apply_commit(c1, f1)

    f2 = {"src/core.py": b"VALUE = 2\n", "README.md": b"# Hiding Face P2P VCS\n"}
    c2 = build_commit(
        f2,
        h1,
        "m2",
        "add third maintainer and bump core",
        kind="governance",
        governance_update={"add_maintainers": [KeyIdentity("m3", m3.public_key_b64, sig_alg).to_dict()]},
    )
    c2 = c2.with_maintainer_signature("m1", m1).with_maintainer_signature("m2", m2)
    att2 = sign_ci_attestation(c2.commit_hash, "ci-1", v1, True, True, 80, 78, True, True)
    c2 = c2.with_ci_attestation(att2)
    h2 = seed_vcs.apply_commit(c2, f2)

    seed_node = SwarmNode(store=seed_store, policy=load_policy("trace-act-hr11301"), port=0)
    fresh_vcs = HidingFaceVCS(tmp_path / "fresh_zero_github_peer" / "vcs")

    async def _run() -> None:
        seed_url = await seed_node.start()
        try:
            summary = await sync_vcs_from_peers(fresh_vcs, [seed_url], initial_governance=genesis_gov)
            assert summary["commits_applied"] == 2
            assert summary["head"] == h2
            assert summary["verified_locally"] is True
            assert fresh_vcs.head == seed_vcs.head
            assert "m3" in fresh_vcs.governance.maintainers
            assert fresh_vcs.get_blob(c2.file_hashes["src/core.py"]) == b"VALUE = 2\n"
        finally:
            await seed_node.stop()

    asyncio.run(_run())


def test_blind_encrypted_swarm_relay_over_live_p2p_node(tmp_path: Path) -> None:
    alice_kp = HybridKemKeyPair.generate()
    bob_kp = HybridKemKeyPair.generate()
    coord = SwarmCoordinator(tmp_path / "alice_swarms.json")
    sw = coord.form_swarm("courage-night-swarm", SwarmKind.AGENT_SWARM, "alice", alice_kp)
    sid = sw["swarm_id"]
    coord.join_swarm(
        sid,
        "alice",
        alice_kp,
        SwarmMember("bob", "courage_agent", bob_kp.public_key_b64, bob_kp.kem_alg),
    )

    private_note = "private-reasoning-step-for-swarm-test"
    enc_msg = coord.post_encrypted_message(
        sid,
        "alice",
        alice_kp,
        {"reasoning": private_note, "patch_score": 0.99},
        kind="reasoning_trace",
    )

    relay_store = ModelStore(tmp_path / "blind_relay")
    relay_node = SwarmNode(store=relay_store, policy=load_policy("trace-act-hr11301"), port=0)

    async def _run() -> None:
        relay_url = await relay_node.start()
        try:
            client = PrivateCIMeshClient()
            ack = await client.relay_encrypted_swarm_message(relay_url, enc_msg.to_dict())
            assert ack["relayed"] is True
            assert ack["blind_ciphertext_only"] is True

            # Relay node holds ciphertext ONLY and zero plaintext reasoning trace
            raw_relay_dump = json.dumps(relay_node._blind_swarm_relay)
            assert private_note not in raw_relay_dump

            fetched = await client.fetch_relayed_swarm_messages(relay_url, sid)
            assert len(fetched) == 1
            msg = fetched[0]
            # Bob unwraps the swarm group key and decrypts the relayed ciphertext
            bob_group_key = coord.unwrap_group_key(sid, "bob", bob_kp, epoch=int(msg["epoch"]))
            aad = f"hidingface:swarm:msg:v1:{sid}:{msg['epoch']}:{msg['sender_id']}:{msg['kind']}".encode("utf-8")
            pt = AESGCM(bob_group_key).decrypt(
                base64.b64decode(msg["nonce_b64"]),
                base64.b64decode(msg["ciphertext_b64"]),
                aad,
            )
            decoded = json.loads(pt.decode("utf-8"))
            assert decoded["reasoning"] == private_note
            assert decoded["patch_score"] == 0.99
        finally:
            await relay_node.stop()

    asyncio.run(_run())
