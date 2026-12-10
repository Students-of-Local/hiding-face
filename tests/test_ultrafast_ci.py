"""Tests for Hiding Face's built-in ultrafast content-addressed decentralized CI engine."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from hidingface import (
    HYBRID_PQ_SIG_ALG,
    KeyPair,
    UltrafastCIRunner,
    post_quantum_native_available,
)
from hidingface.cli import main as cli_main
from hidingface.crypto import verify_payload


def test_ultrafast_ci_fail_fast_malware_and_cached_attestation(tmp_path: Path) -> None:
    repo = tmp_path / "mini_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "math_mod.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_math.py").write_text(
        "import sys\nsys.path.insert(0, 'src')\nfrom math_mod import add\ndef test_add(): assert add(2, 3) == 5\n",
        encoding="utf-8",
    )

    sig_alg = HYBRID_PQ_SIG_ALG if post_quantum_native_available() else "ed25519"
    v_kp = KeyPair.generate(sig_alg=sig_alg)
    runner = UltrafastCIRunner(repo_root=repo, cache_dir=tmp_path / "cas")

    # 1. Cold run passes all stages and emits signed Hybrid PQ CIAttestation
    r1 = runner.run(
        amorphous_iterations=3,
        include_python_tests=True,
        include_rust_tests=False,
        python_exe=sys.executable,
        verifier_id="ci-verifier-1",
        verifier_key=v_kp,
        baseline_tests_count=1,
    )
    assert r1.passed is True
    assert r1.tests_count == 1
    assert r1.cache_hits == 0
    assert r1.attestation is not None
    assert verify_payload(
        r1.attestation.signable_payload(),
        r1.attestation.signature,
        v_kp.public_key_b64,
        sig_alg=sig_alg,
    )

    # 2. Warm run hits content-addressed cache for all 4 deterministic checks
    # (malware_gate + non_vacuous_tests + hygiene + python_tests),
    # while ALWAYS running fresh uncached amorphous mutations!
    r2 = runner.run(
        amorphous_iterations=3,
        include_python_tests=True,
        include_rust_tests=False,
        python_exe=sys.executable,
        verifier_id="ci-verifier-1",
        verifier_key=v_kp,
        baseline_tests_count=1,
    )
    assert r2.passed is True
    assert r2.cache_hits == 4
    amorphous_chk = [c for c in r2.checks if c.name == "amorphous_fuzz"][0]
    assert amorphous_chk.cached is False

    # 3. Injecting malware fails fast in Stage 0 before running pytest!
    (repo / "src" / "backdoor.py").write_text("import os\nos.system('id')\n", encoding="utf-8")
    r3 = runner.run(
        amorphous_iterations=3,
        include_python_tests=True,
        include_rust_tests=False,
        python_exe=sys.executable,
    )
    assert r3.passed is False
    assert len(r3.checks) == 1
    assert r3.checks[0].name == "malware_gate"
    assert r3.attestation is None


def test_cli_hidf_ci_run(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "cli_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "ok.py").write_text("x = 42\n", encoding="utf-8")
    rc = cli_main(["--data-dir", str(tmp_path / "store"), "ci", "run", "--repo", str(repo), "--no-python", "--no-rust", "--iterations", "2", "--sign"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["passed"] is True
    assert out["attestation"] is not None


def test_decentralized_ci_auto_merge_enforces_quorum_and_blocks_regressions(tmp_path: Path) -> None:
    from hidingface import (
        GENESIS_PARENT,
        DecentralizedAutoMerger,
        GovernanceState,
        HidingFaceVCS,
        KeyIdentity,
        build_commit,
    )

    repo = tmp_path / "auto_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    v1_src = b"def double(n: int) -> int:\n    return n * 2\n"
    t1_src = b"import sys\nsys.path.insert(0, 'src')\nfrom mod import double\ndef test_double(): assert double(4) == 8\n"
    (repo / "src" / "mod.py").write_bytes(v1_src)
    (repo / "tests" / "test_mod.py").write_bytes(t1_src)

    m1 = KeyPair.generate()
    m2 = KeyPair.generate()
    ci1 = KeyPair.generate()
    ci2 = KeyPair.generate()
    gov = GovernanceState(
        quorum_threshold=2,
        ci_quorum_threshold=2,
        maintainers={
            "m1": KeyIdentity("m1", m1.public_key_b64),
            "m2": KeyIdentity("m2", m2.public_key_b64),
        },
        ci_verifiers={
            "ci1": KeyIdentity("ci1", ci1.public_key_b64),
            "ci2": KeyIdentity("ci2", ci2.public_key_b64),
        },
    )
    vcs = HidingFaceVCS(tmp_path / "vcs")
    vcs.init_repo(gov)
    g_files = {"src/mod.py": v1_src}
    c0 = build_commit(g_files, GENESIS_PARENT, "m1", "genesis").with_maintainer_signature("m1", m1).with_maintainer_signature("m2", m2)
    h0 = vcs.apply_commit(c0, g_files)

    # Candidate v2 with 2-of-2 maintainer quorum -> auto-verified by 2 independent CI verifiers and auto-merged!
    v2_src = b"def double(n: int) -> int:\n    return n + n\n"
    (repo / "src" / "mod.py").write_bytes(v2_src)
    v2_files = {"src/mod.py": v2_src}
    c1 = build_commit(v2_files, h0, "m1", "optimize double").with_maintainer_signature("m1", m1).with_maintainer_signature("m2", m2)

    runner = UltrafastCIRunner(repo_root=repo, cache_dir=tmp_path / "cas")
    merger = DecentralizedAutoMerger(runner)
    res = merger.verify_and_auto_merge(
        vcs=vcs,
        commit=c1,
        files=v2_files,
        verifiers=[("ci1", ci1), ("ci2", ci2)],
        baseline_tests_count=1,
        amorphous_iterations=2,
        include_python_tests=True,
        include_rust_tests=False,
        python_exe=sys.executable,
    )
    assert res.merged is True
    assert res.attestations_collected == 2
    assert vcs.head == c1.commit_hash

    # Broken candidate fails deep CI and is NEVER auto-merged
    bad_src = b"def double(n: int) -> int:\n    return n * 99\n"
    (repo / "src" / "mod.py").write_bytes(bad_src)
    bad_files = {"src/mod.py": bad_src}
    c_bad = build_commit(bad_files, vcs.head, "m1", "broken math").with_maintainer_signature("m1", m1).with_maintainer_signature("m2", m2)
    res_bad = merger.verify_and_auto_merge(
        vcs=vcs,
        commit=c_bad,
        files=bad_files,
        verifiers=[("ci1", ci1), ("ci2", ci2)],
        baseline_tests_count=1,
        amorphous_iterations=2,
        include_python_tests=True,
        include_rust_tests=False,
        python_exe=sys.executable,
    )
    assert res_bad.merged is False
    assert vcs.head == c1.commit_hash


def test_non_vacuous_test_gate_blocks_gaming_and_passes_real_repo() -> None:
    from hidingface import audit_test_tree_non_vacuous, collect_repo_source_files

    # 1. Catch vacuous tests (assert True, x == x, empty pass, pytest.skip)
    for bad_test in [
        b"def test_empty():\n    pass\n",
        b"def test_const():\n    assert True\n",
        b"def test_tautology():\n    x = 5\n    assert x == x\n",
        b"import pytest\n@pytest.mark.skip\ndef test_skipped():\n    assert 1 == 2\n",
    ]:
        ok, _, findings = audit_test_tree_non_vacuous({"tests/test_fake.py": bad_test})
        assert not ok and findings

    # 2. Prove Hiding Face's OWN entire test suite passes the non-vacuous gate with hundreds of real assertions!
    repo_root = Path(__file__).resolve().parents[1]
    repo_files = collect_repo_source_files(repo_root)
    ok_real, real_asserts, findings_real = audit_test_tree_non_vacuous(repo_files)
    assert ok_real, findings_real
    assert real_asserts >= 200


def test_opportunistic_device_schedule_pause_hours_battery_and_live_swarm(tmp_path: Path, capsys) -> None:
    import asyncio
    import struct
    from hidingface import KeyPair, ModelMetadata, ModelStore, OperatorSchedulePolicy, SwarmNode, load_policy
    from hidingface.swarm import _http_get

    # Midnight-wrapping overnight schedule (22:00 - 07:00 UTC), AC-only, yields above 0.70 CPU load
    sched = OperatorSchedulePolicy(
        allow_seeding=True,
        allow_inference=True,
        allow_lora_train=True,
        active_start_hour_utc=22,
        active_end_hour_utc=7,
        require_ac_power=True,
        max_cpu_load_ratio=0.70,
        max_gpu_percent=40,
    )
    assert sched.is_role_active("seeding", now_hour_utc=23, on_ac_power=True, cpu_load_ratio=0.2)[0] is True
    assert sched.is_role_active("lora_train", now_hour_utc=3, on_ac_power=True, cpu_load_ratio=0.3)[0] is True
    assert sched.is_role_active("seeding", now_hour_utc=14, on_ac_power=True, cpu_load_ratio=0.1)[0] is False
    assert sched.is_role_active("seeding", now_hour_utc=23, on_ac_power=False, cpu_load_ratio=0.1)[0] is False
    assert sched.is_role_active("seeding", now_hour_utc=23, on_ac_power=True, cpu_load_ratio=0.9)[0] is False

    # Live SwarmNode instantly honors `hidf schedule pause` -> 503 NODE_PAUSED, then `resume` -> 200 OK!
    store = ModelStore(tmp_path / "store")
    pol = load_policy("trace-act-hr11301")
    w = tmp_path / "m.gguf"
    w.write_bytes(struct.pack("<4sIQQ", b"GGUF", 3, 1, 0) + b"\x00" * 2048)
    m = store.pack_model(
        w,
        ModelMetadata(model_id="local/sched-1b", version="1.0.0", license="MIT", origin_country="US", parameters_billions=1.0),
        policy=pol,
        signing_key=KeyPair.generate(),
    )
    chunk_sha = m.files[0].chunks[0].sha256

    async def _live_toggle() -> None:
        node = SwarmNode(store=store, policy=pol, host="127.0.0.1", port=0)
        url = await node.start()
        try:
            st1, _, _ = await _http_get(url, f"/v1/chunks/{m.merkle_root}/{chunk_sha}")
            assert st1 == 200

            assert cli_main(["--data-dir", str(tmp_path / "store"), "schedule", "pause"]) == 0
            capsys.readouterr()
            st2, _, b2 = await _http_get(url, f"/v1/chunks/{m.merkle_root}/{chunk_sha}")
            assert st2 == 503
            assert json.loads(b2)["error"] == "NODE_PAUSED"

            assert cli_main(["--data-dir", str(tmp_path / "store"), "schedule", "resume"]) == 0
            capsys.readouterr()
            st3, _, _ = await _http_get(url, f"/v1/chunks/{m.merkle_root}/{chunk_sha}")
            assert st3 == 200

            assert cli_main(["--data-dir", str(tmp_path / "store"), "schedule", "set", "--hours", "22-7", "--ac-only", "on", "--gpu-percent", "35"]) == 0
            s_out = json.loads(capsys.readouterr().out)
            assert s_out["active_start_hour_utc"] == 22 and s_out["active_end_hour_utc"] == 7
            assert s_out["require_ac_power"] is True and s_out["max_gpu_percent"] == 35
        finally:
            await node.stop()

    asyncio.run(_live_toggle())
