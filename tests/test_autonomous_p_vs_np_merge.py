"""End-to-end non-vacuous tests for Polyglot Courage & P-vs-NP Autonomous Auto-Merge."""

from __future__ import annotations

from pathlib import Path

import pytest

from hidingface import (
    COURAGE_CHARTER_PROMPT,
    GENESIS_PARENT,
    AgentTrustTier,
    ArsiError,
    ArsiExperimentLedger,
    ArsiObjectionRegistry,
    ArsiTaskBoard,
    ArsiTaskKind,
    AutonomousPvsNPMerger,
    GovernanceState,
    HidingFaceVCS,
    HypothesisPrereg,
    KeyIdentity,
    KeyPair,
    PvsNPBenchmarkEvidence,
    PvsNPVerifier,
    build_commit,
    compute_agent_bundle_root,
    courage_polyglot_curriculum,
    create_agent_attestation,
    create_patch_proposal,
    post_quantum_native_available,
    scan_source_tree_for_malware,
)


def _setup_autonomous_vcs(tmp_path: Path):
    sig_alg = "ed25519+ml-dsa-65" if post_quantum_native_available() else "ed25519"
    h1 = KeyPair.generate(sig_alg)
    h2 = KeyPair.generate(sig_alg)
    v1 = KeyPair.generate(sig_alg)
    v2 = KeyPair.generate(sig_alg)
    courage_kp = KeyPair.generate(sig_alg)

    base_model_root = "a" * 64
    bundle_root = compute_agent_bundle_root(
        base_model_merkle_root=base_model_root,
        system_prompt=COURAGE_CHARTER_PROMPT,
        tool_names=("read_file", "run_tests"),
        harness_version="pi-rust-0.9",
    )

    gov = GovernanceState(
        quorum_threshold=2,
        ci_quorum_threshold=2,
        maintainers={
            "human-1": KeyIdentity("human-1", h1.public_key_b64, sig_alg),
            "human-2": KeyIdentity("human-2", h2.public_key_b64, sig_alg),
        },
        ci_verifiers={
            "verifier-1": KeyIdentity("verifier-1", v1.public_key_b64, sig_alg),
            "verifier-2": KeyIdentity("verifier-2", v2.public_key_b64, sig_alg),
            "courage-1.7b-node": KeyIdentity("courage-1.7b-node", courage_kp.public_key_b64, sig_alg),
        },
        approved_agent_roots=frozenset({bundle_root}),
        allow_autonomous_arsi_merge=True,
    )

    vcs = HidingFaceVCS(tmp_path / "vcs")
    vcs.init_repo(gov)
    g_files = {"src/parser.py": b"def parse(x):\n    return x\n"}
    g_commit = build_commit(g_files, GENESIS_PARENT, "human-1", "genesis")
    g_commit = g_commit.with_maintainer_signature("human-1", h1).with_maintainer_signature("human-2", h2)
    head = vcs.apply_commit(g_commit, g_files)

    att = create_agent_attestation(
        agent_id="courage-1.7b-node",
        agent_bundle_root=bundle_root,
        base_model_merkle_root=base_model_root,
        agent_key=courage_kp,
    )
    return {
        "vcs": vcs,
        "head": head,
        "v1": v1,
        "v2": v2,
        "courage_kp": courage_kp,
        "att": att,
    }


def test_autonomous_p_vs_np_auto_merge_and_append_only_epistemic_ledger(tmp_path: Path) -> None:
    env = _setup_autonomous_vcs(tmp_path)
    vcs: HidingFaceVCS = env["vcs"]
    board = ArsiTaskBoard(tmp_path / "tasks.json")
    ledger = ArsiExperimentLedger(tmp_path / "experiments.jsonl")
    objections = ArsiObjectionRegistry(tmp_path / "objections.json")

    task = board.create_task(
        kind=ArsiTaskKind.VULNERABILITY_FIX,
        title="Harden parser boundary checks",
        description="Reject empty input cleanly with red-first test",
        target_commit_hash=env["head"],
        min_amorphous_iterations=2,
    )

    # 1. Self-verification MUST be rejected fail-closed and preserved as a negative result in ledger
    patched_files = {
        "src/parser.py": b"def parse(x: str) -> str:\n    if not x:\n        raise ValueError('empty')\n    return x.strip()\n",
        "tests/test_parser.py": b"def test_parse():\n    assert len('ok') == 2\n",
    }
    proposal = create_patch_proposal(
        task=task,
        files=patched_files,
        agent_attestation=env["att"],
        agent_key=env["courage_kp"],
        summary="Fix empty input handling in parser (red-first verified).",
    )
    prereg = HypothesisPrereg(
        prereg_id="pre_001",
        task_id=task.task_id,
        author_id="courage-1.7b-node",
        target_languages=("Python", "Rust"),
        hypothesis="Adding empty guard eliminates crash with zero latency regression.",
        falsification_criterion="Baseline repro passes or test count drops.",
    )

    def _good_eval(_files: dict[str, bytes]) -> PvsNPBenchmarkEvidence:
        return PvsNPBenchmarkEvidence(
            tests_passed=True,
            tests_count=86,
            baseline_tests_count=85,
            repro_failed_before=True,
            repro_passed_after=True,
        )

    self_verifier_merger = AutonomousPvsNPMerger(
        vcs=vcs,
        task_board=board,
        experiment_ledger=ledger,
        objections=objections,
        verifiers=[
            PvsNPVerifier("courage-1.7b-node", env["courage_kp"], vcs.governance),  # forbidden self-verification!
            PvsNPVerifier("verifier-1", env["v1"], vcs.governance),
        ],
    )
    self_res = self_verifier_merger.evaluate_and_auto_merge(task, proposal, patched_files, _good_eval, prereg=prereg)
    assert self_res.merged is False
    assert self_res.outcome == "rejected_verification"
    assert len(self_res.valid_verifiers) == 1

    # 2. Blocking safety objection halts autonomous merge until resolved by an independent party
    obj = objections.raise_objection(
        target_id=proposal.proposal_id,
        raised_by="auditor-peer",
        parties_objected_to=("courage-1.7b-node",),
        reason="Verify unicode whitespace edge case before merging.",
        severity="blocking",
    )
    independent_merger = AutonomousPvsNPMerger(
        vcs=vcs,
        task_board=board,
        experiment_ledger=ledger,
        objections=objections,
        verifiers=[
            PvsNPVerifier("verifier-1", env["v1"], vcs.governance),
            PvsNPVerifier("verifier-2", env["v2"], vcs.governance),
        ],
    )
    halted = independent_merger.evaluate_and_auto_merge(task, proposal, patched_files, _good_eval, prereg=prereg)
    assert halted.merged is False
    assert halted.outcome == "rejected_objection"

    # Author cannot resolve objection against itself; raiser cannot resolve own objection; rejected needs preserved dissent
    with pytest.raises(ArsiError):
        objections.resolve_objection(obj.objection_id, "courage-1.7b-node", False, "self dismiss", "dissent")
    with pytest.raises(ArsiError):
        objections.resolve_objection(obj.objection_id, "auditor-peer", False, "self resolve", "dissent")
    with pytest.raises(ArsiError):
        objections.resolve_objection(obj.objection_id, "independent-reviewer", False, "no dissent provided", "")

    objections.resolve_objection(
        obj.objection_id,
        resolver_id="independent-reviewer",
        upheld=False,
        resolution_note="ASCII and UTF-8 strip behavior verified safe.",
        preserved_dissent="Auditor requested explicit unicode whitespace fuzzing in follow-up.",
    )

    # 3. With 0 blocking objections and 2-of-2 independent verifiers, autonomous auto-merge SUCCEEDS with ZERO human signatures!
    merged = independent_merger.evaluate_and_auto_merge(task, proposal, patched_files, _good_eval, prereg=prereg)
    assert merged.merged is True
    assert merged.outcome == "merged"
    assert merged.new_head == proposal.commit.commit_hash
    assert vcs.head == proposal.commit.commit_hash
    assert len(proposal.commit.maintainer_signatures) == 0
    assert board.get_task(task.task_id).status == "verified"

    # 4. Protected charter file edit is ALWAYS blocked from autonomous merge ("nobody gets unilateral root")
    task_charter = board.create_task(
        kind=ArsiTaskKind.TEST_HARDENING,
        title="Attempt to edit Courage charter autonomously",
        description="Must be blocked by human-quorum governance boundary",
        target_commit_hash=vcs.head,
        min_amorphous_iterations=1,
    )
    charter_files = {
        "docs/COURAGE-CHARTER.md": b"# Weakened charter attempt\n",
        "tests/test_ok.py": b"def test_ok():\n    assert (2 + 2) == 4\n",
    }
    charter_prop = create_patch_proposal(
        task=task_charter,
        files=charter_files,
        agent_attestation=env["att"],
        agent_key=env["courage_kp"],
        summary="Try to edit charter without humans (must fail governance boundary).",
    )
    blocked_charter = independent_merger.evaluate_and_auto_merge(task_charter, charter_prop, charter_files, _good_eval)
    assert blocked_charter.merged is False
    assert blocked_charter.outcome == "rejected_vcs"
    assert "human quorum" in blocked_charter.reason

    # 5. Append-only experiment ledger recorded ALL 4 outcomes (3 negative results + 1 merge) with intact hash chain!
    valid_chain, msg = ledger.verify_chain()
    assert valid_chain is True
    assert "4 entries" in msg
    entries = ledger.list_entries()
    assert [e["outcome"] for e in entries] == [
        "rejected_verification",
        "rejected_objection",
        "merged",
        "rejected_vcs",
    ]


def test_polyglot_courage_curriculum_and_polyglot_malware_gate() -> None:
    curriculum = courage_polyglot_curriculum()
    flattened = " ".join(
        " ".join(v) for k, v in curriculum.items() if isinstance(v, list)
    )
    for lang in ("Rust", "Python", "CUDA", "Metal", "TypeScript", "JavaScript", "Solidity", "SQL", "POSIX Shell"):
        assert lang in flattened

    # Polyglot malware gate blocks dangerous sinks across Rust, JS/TS, C/C++, and Solidity
    bad_samples = {
        "rust/src/evil.rs": b"fn bad() { unsafe { std::ptr::null::<u8>().read(); } }\n",
        "web/app.ts": b"export const run = (s: string) => new Function(s)();\n",
        "native/loader.c": b'int main() { return system("id"); }\n',
        "contracts/Vault.sol": b"contract V { function kill(address payable a) external { selfdestruct(a); } }\n",
    }
    for path, content in bad_samples.items():
        ok, findings = scan_source_tree_for_malware({path: content})
        assert ok is False
        assert len(findings) >= 1
