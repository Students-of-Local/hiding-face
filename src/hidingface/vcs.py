"""Decentralized Git-Like Content-Addressed VCS, Quorum Governance & Decentralized CI.

Designed so Hiding Face survives any centralized GitHub/forge takedown while
making it impossible for any single maintainer (even a founder) to push
malware or unverified regressions:

1. Content-addressed commits & blobs synced peer-to-peer (`/v1/vcs/*`).
2. M-of-N Maintainer Quorum signatures (Ed25519, NIST FIPS 204 ML-DSA-65, or
   Hybrid `ed25519+ml-dsa-65`) for code updates and adding/removing maintainers.
3. Unbypassable Founder-Proof Source Malware Gate (`scan_source_tree_for_malware`):
   runs deterministically on EVERY commit regardless of who signed it, blocking
   binary executables, obfuscated dynamic execution (`eval`/`exec` on decoded
   blobs, `marshal.loads`, `pickle.loads`, `ctypes` shellcode loaders), and
   reverse shells using Python AST inspection + binary magic analysis.
4. Decentralized K-of-M CI Attestations (`CIAttestation`): advancing the
   canonical `main` branch requires independent signed proofs from K verifier
   nodes confirming malware scan pass, test pass, amorphous fuzz pass, and
   zero regressions (`tests_count >= baseline_tests_count`).
"""

from __future__ import annotations

import ast
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hidingface._io import atomic_write_bytes, atomic_write_text, file_lock
from hidingface.crypto import (
    DEFAULT_HASH_ALG,
    DEFAULT_SIG_ALG,
    KeyPair,
    UnsupportedAlgorithmError,
    canonical_json_bytes,
    compute_merkle_root,
    hash_hex,
    sha256_hex,
    sign_payload,
    verify_payload,
)
from hidingface.scanner import FORBIDDEN_EXECUTABLE_MAGICS
from hidingface.security import SecurityError, sanitize_relative_path

GENESIS_PARENT = "0" * 64

FORBIDDEN_SOURCE_EXTENSIONS = frozenset(
    {".exe", ".dll", ".so", ".dylib", ".pkl", ".pickle", ".pyc", ".pyo", ".wasm", ".bin", ".class"}
)

SHELL_BACKDOOR_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"/dev/tcp/\S+/\d+", re.I), "bash /dev/tcp reverse shell"),
    (re.compile(r"\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh|python3?)\b", re.I), "remote pipe-to-shell dropper"),
    (re.compile(r"\bnc(?:at)?\b[^\n]{0,80}\s-e\s+(?:/bin/)?(?:sh|bash)", re.I), "netcat reverse shell"),
    (re.compile(r"bash\s+-i\s+>&\s+/dev/", re.I), "interactive bash reverse shell"),
)

POLYGLOT_DANGEROUS_PATTERNS: dict[str, tuple[tuple[re.Pattern[str], str], ...]] = {
    ".rs": (
        (re.compile(r"\bunsafe\s*\{"), "forbidden Rust unsafe block (#![forbid(unsafe_code)] policy)"),
    ),
    ".js": (
        (re.compile(r"\bnew\s+Function\s*\("), "forbidden JS dynamic Function constructor"),
        (re.compile(r"\beval\s*\("), "forbidden JS eval() call"),
        (re.compile(r"\bchild_process\b"), "forbidden JS child_process shell execution"),
    ),
    ".ts": (
        (re.compile(r"\bnew\s+Function\s*\("), "forbidden TS dynamic Function constructor"),
        (re.compile(r"\beval\s*\("), "forbidden TS eval() call"),
        (re.compile(r"\bchild_process\b"), "forbidden TS child_process shell execution"),
    ),
    ".c": (
        (re.compile(r"\bsystem\s*\("), "forbidden C system() shell execution"),
        (re.compile(r"\bpopen\s*\("), "forbidden C popen() shell execution"),
    ),
    ".cpp": (
        (re.compile(r"\bsystem\s*\("), "forbidden C++ system() shell execution"),
        (re.compile(r"\bpopen\s*\("), "forbidden C++ popen() shell execution"),
    ),
    ".sol": (
        (re.compile(r"\bselfdestruct\s*\("), "forbidden Solidity selfdestruct()"),
        (re.compile(r"\bdelegatecall\s*\("), "forbidden Solidity unguarded delegatecall()"),
    ),
}

PROTECTED_GOVERNANCE_PREFIXES = (
    "docs/COURAGE-CHARTER.md",
    "policy/courage-family.json",
    ".github/",
)


class VcsError(ValueError):
    """Raised fail-closed when a decentralized VCS commit, quorum, or CI proof fails."""


def _ast_scan_python_malware(rel_path: str, source_text: str) -> list[str]:
    """Deterministic Python AST scan catching obfuscated backdoors without false positives."""
    findings: list[str] = []
    try:
        tree = ast.parse(source_text, filename=rel_path)
    except SyntaxError as exc:
        findings.append(f"Python syntax error in '{rel_path}': {exc.msg} (line {exc.lineno}).")
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                fn_name = f"{parent}.{node.func.attr}" if parent else node.func.attr

            # 1. Block direct eval()/exec() calls anywhere in submitted code
            if fn_name in ("eval", "exec"):
                findings.append(f"Forbidden dynamic code execution '{fn_name}()' in '{rel_path}:{node.lineno}'.")
            # 2. Block unsafe deserializers
            if fn_name in ("pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "dill.loads"):
                findings.append(f"Forbidden unsafe deserializer '{fn_name}()' in '{rel_path}:{node.lineno}'.")
            # 3. Block native DLL/shellcode loaders
            if fn_name in ("ctypes.CDLL", "ctypes.WinDLL", "ctypes.PyDLL", "ctypes.CFUNCTYPE"):
                findings.append(f"Forbidden native loader '{fn_name}()' in '{rel_path}:{node.lineno}'.")
            # 4. Block os.system / os.popen shell execution
            if fn_name in ("os.system", "os.popen"):
                findings.append(f"Forbidden shell execution '{fn_name}()' in '{rel_path}:{node.lineno}'.")
            # 5. Block subprocess(..., shell=True)
            if fn_name.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(f"Forbidden subprocess(shell=True) in '{rel_path}:{node.lineno}'.")
    return findings


def scan_source_tree_for_malware(files: dict[str, bytes]) -> tuple[bool, tuple[str, ...]]:
    """Unbypassable founder-proof malware gate run on EVERY VCS commit and ARSI patch."""
    if not files:
        return False, ("Empty commit tree rejected.",)

    findings: list[str] = []
    for raw_path, raw_bytes in sorted(files.items()):
        try:
            rel_path = sanitize_relative_path(raw_path)
        except SecurityError as exc:
            findings.append(str(exc))
            continue

        ext = Path(rel_path).suffix.lower()
        if ext in FORBIDDEN_SOURCE_EXTENSIONS:
            findings.append(f"Forbidden binary/executable artifact '{rel_path}' in source commit.")
            continue

        head = raw_bytes[:64]
        for magic, label in FORBIDDEN_EXECUTABLE_MAGICS:
            if head.startswith(magic):
                # Allow legitimate text shebangs in .sh/.py and Rust `#![forbid(...)]` inner attributes in .rs
                if magic == b"#!" and (
                    ext in (".sh", ".py") or (ext == ".rs" and head.startswith(b"#!["))
                ):
                    continue
                findings.append(f"File '{rel_path}' contains forbidden {label} magic bytes.")

        if ext in (".py", ".rs", ".sh", ".yml", ".yaml", ".toml", ".js", ".ts", ".c", ".cpp", ".sol"):
            text = raw_bytes.decode("utf-8", errors="replace")
            for pat, label in SHELL_BACKDOOR_PATTERNS:
                if pat.search(text):
                    findings.append(f"Detected {label} in '{rel_path}'.")
            for pat, label in POLYGLOT_DANGEROUS_PATTERNS.get(ext, ()):
                if pat.search(text):
                    findings.append(f"Detected {label} in '{rel_path}'.")
            if ext == ".py":
                findings.extend(_ast_scan_python_malware(rel_path, text))

    return (len(findings) == 0), tuple(findings)


def _is_tautological_assert(test_expr: ast.expr) -> bool:
    """Detect vacuous constant or self-identical assertions like `assert True`, `assert 1 == 1`, `assert x == x`."""
    if isinstance(test_expr, ast.Constant):
        return bool(test_expr.value)
    if isinstance(test_expr, ast.UnaryOp) and isinstance(test_expr.op, ast.Not):
        if isinstance(test_expr.operand, ast.Constant) and not bool(test_expr.operand.value):
            return True
    if isinstance(test_expr, ast.Compare) and len(test_expr.ops) == 1 and len(test_expr.comparators) == 1:
        op = test_expr.ops[0]
        if isinstance(op, (ast.Eq, ast.Is)):
            if ast.dump(test_expr.left) == ast.dump(test_expr.comparators[0]):
                return True
    return False


def audit_test_tree_non_vacuous(files: dict[str, bytes]) -> tuple[bool, int, tuple[str, ...]]:
    """P-time AST gate rejecting vacuous, assertion-less, tautological, or skip-gamed tests.

    Returns `(passed, real_assertion_count, findings)`.
    """
    findings: list[str] = []
    total_real_assertions = 0

    for raw_path, raw_bytes in sorted(files.items()):
        rel = raw_path.replace("\\", "/")
        if not (rel.endswith(".py") and (rel.startswith("tests/") or Path(rel).name.startswith("test_"))):
            continue
        try:
            tree = ast.parse(raw_bytes.decode("utf-8", errors="replace"), filename=rel)
        except SyntaxError as exc:
            findings.append(f"Syntax error in test file '{rel}:{exc.lineno}': {exc.msg}")
            continue

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not node.name.startswith("test_"):
                continue

            # Reject unconditional @pytest.mark.skip / @pytest.mark.xfail bypasses on submitted tests
            for dec in node.decorator_list:
                d_str = ast.dump(dec)
                if "attr='skip'" in d_str or "attr='xfail'" in d_str:
                    findings.append(f"Unconditional skip/xfail decorator rejected in '{rel}:{node.name}'.")

            real_asserts_in_fn = 0
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assert):
                    if _is_tautological_assert(sub.test):
                        findings.append(
                            f"Vacuous tautological assertion in '{rel}:{node.name}' (line {sub.lineno})."
                        )
                    else:
                        real_asserts_in_fn += 1
                elif isinstance(sub, ast.Call):
                    fn_dump = ast.dump(sub.func)
                    if "attr='raises'" in fn_dump or "attr='warns'" in fn_dump:
                        real_asserts_in_fn += 1
                    elif "attr='skip'" in fn_dump and "id='pytest'" in fn_dump:
                        findings.append(f"Runtime pytest.skip() rejected in '{rel}:{node.name}' (line {sub.lineno}).")

            if real_asserts_in_fn == 0:
                findings.append(
                    f"Vacuous test function '{rel}:{node.name}' has zero real assertions or raises checks."
                )
            total_real_assertions += real_asserts_in_fn

    return (len(findings) == 0), total_real_assertions, tuple(findings)


def compute_tree_root(files: dict[str, bytes], hash_alg: str = DEFAULT_HASH_ALG) -> str:
    """Compute deterministic Merkle root over sorted `(path, content_digest)` pairs."""
    leaf_hashes: list[str] = []
    for raw_path in sorted(files.keys()):
        rel = sanitize_relative_path(raw_path)
        blob_digest = hash_hex(files[raw_path], hash_alg=hash_alg)
        entry_hash = hash_hex(f"{rel}:{blob_digest}".encode("utf-8"), hash_alg=hash_alg)
        leaf_hashes.append(entry_hash)
    return compute_merkle_root(leaf_hashes, hash_alg=hash_alg)


@dataclass(frozen=True)
class KeyIdentity:
    actor_id: str
    public_key_b64: str
    sig_alg: str = DEFAULT_SIG_ALG

    def to_dict(self) -> dict[str, str]:
        return {
            "actor_id": self.actor_id,
            "public_key_b64": self.public_key_b64,
            "sig_alg": self.sig_alg,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> KeyIdentity:
        return cls(
            actor_id=str(data["actor_id"]),
            public_key_b64=str(data["public_key_b64"]),
            sig_alg=str(data.get("sig_alg", DEFAULT_SIG_ALG)).strip().lower(),
        )


@dataclass(frozen=True)
class GovernanceState:
    """Quorum state controlling trusted maintainers, decentralized CI verifiers, and ARSI agents."""

    quorum_threshold: int
    ci_quorum_threshold: int
    maintainers: dict[str, KeyIdentity]
    ci_verifiers: dict[str, KeyIdentity]
    approved_agent_roots: frozenset[str] = frozenset()
    allow_autonomous_arsi_merge: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "quorum_threshold": self.quorum_threshold,
            "ci_quorum_threshold": self.ci_quorum_threshold,
            "maintainers": {k: v.to_dict() for k, v in sorted(self.maintainers.items())},
            "ci_verifiers": {k: v.to_dict() for k, v in sorted(self.ci_verifiers.items())},
            "approved_agent_roots": sorted(self.approved_agent_roots),
        }
        if self.allow_autonomous_arsi_merge:
            out["allow_autonomous_arsi_merge"] = True
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GovernanceState:
        return cls(
            quorum_threshold=int(data["quorum_threshold"]),
            ci_quorum_threshold=int(data["ci_quorum_threshold"]),
            maintainers={
                k: KeyIdentity.from_dict(v) for k, v in data.get("maintainers", {}).items()
            },
            ci_verifiers={
                k: KeyIdentity.from_dict(v) for k, v in data.get("ci_verifiers", {}).items()
            },
            approved_agent_roots=frozenset(str(r).lower() for r in data.get("approved_agent_roots", ())),
            allow_autonomous_arsi_merge=bool(data.get("allow_autonomous_arsi_merge", False)),
        )


@dataclass(frozen=True)
class CIAttestation:
    """Independent Decentralized CI verifier proof bound to one exact commit hash."""

    commit_hash: str
    verifier_id: str
    malware_scan_passed: bool
    tests_passed: bool
    tests_count: int
    baseline_tests_count: int
    amorphous_passed: bool
    zero_regressions: bool
    timestamp: int
    signature: str = ""
    sig_alg: str = DEFAULT_SIG_ALG

    def signable_payload(self) -> dict[str, Any]:
        p: dict[str, Any] = {
            "commit_hash": self.commit_hash,
            "verifier_id": self.verifier_id,
            "malware_scan_passed": self.malware_scan_passed,
            "tests_passed": self.tests_passed,
            "tests_count": self.tests_count,
            "baseline_tests_count": self.baseline_tests_count,
            "amorphous_passed": self.amorphous_passed,
            "zero_regressions": self.zero_regressions,
            "timestamp": self.timestamp,
        }
        if self.sig_alg != DEFAULT_SIG_ALG:
            p["sig_alg"] = self.sig_alg
        return p

    def to_dict(self) -> dict[str, Any]:
        out = self.signable_payload()
        out["signature"] = self.signature
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CIAttestation:
        return cls(
            commit_hash=str(data["commit_hash"]).lower(),
            verifier_id=str(data["verifier_id"]),
            malware_scan_passed=bool(data["malware_scan_passed"]),
            tests_passed=bool(data["tests_passed"]),
            tests_count=int(data["tests_count"]),
            baseline_tests_count=int(data["baseline_tests_count"]),
            amorphous_passed=bool(data["amorphous_passed"]),
            zero_regressions=bool(data["zero_regressions"]),
            timestamp=int(data["timestamp"]),
            signature=str(data.get("signature", "")),
            sig_alg=str(data.get("sig_alg", DEFAULT_SIG_ALG)).strip().lower(),
        )


def sign_ci_attestation(
    commit_hash: str,
    verifier_id: str,
    verifier_key: KeyPair,
    malware_scan_passed: bool,
    tests_passed: bool,
    tests_count: int,
    baseline_tests_count: int,
    amorphous_passed: bool,
    zero_regressions: bool,
    now: int | None = None,
) -> CIAttestation:
    ts = int(time.time()) if now is None else int(now)
    unsigned = CIAttestation(
        commit_hash=commit_hash.lower(),
        verifier_id=verifier_id,
        malware_scan_passed=malware_scan_passed,
        tests_passed=tests_passed,
        tests_count=tests_count,
        baseline_tests_count=baseline_tests_count,
        amorphous_passed=amorphous_passed,
        zero_regressions=zero_regressions,
        timestamp=ts,
        signature="",
        sig_alg=verifier_key.sig_alg,
    )
    sig = sign_payload(unsigned.signable_payload(), verifier_key.private_key_b64, sig_alg=verifier_key.sig_alg)
    return CIAttestation(
        commit_hash=unsigned.commit_hash,
        verifier_id=unsigned.verifier_id,
        malware_scan_passed=unsigned.malware_scan_passed,
        tests_passed=unsigned.tests_passed,
        tests_count=unsigned.tests_count,
        baseline_tests_count=unsigned.baseline_tests_count,
        amorphous_passed=unsigned.amorphous_passed,
        zero_regressions=unsigned.zero_regressions,
        timestamp=unsigned.timestamp,
        signature=sig,
        sig_alg=unsigned.sig_alg,
    )


@dataclass(frozen=True)
class VcsCommit:
    """Content-addressed decentralized repository commit (survives GitHub takedown)."""

    parent_hash: str
    tree_root: str
    kind: str  # "code", "governance", or "arsi_patch"
    author_id: str
    message: str
    timestamp: int
    file_hashes: dict[str, str]
    hash_alg: str = DEFAULT_HASH_ALG
    governance_update: dict[str, Any] | None = None
    commit_hash: str = ""
    maintainer_signatures: dict[str, dict[str, str]] = field(default_factory=dict)
    ci_attestations: tuple[CIAttestation, ...] = ()

    def core_body(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "parent_hash": self.parent_hash,
            "tree_root": self.tree_root,
            "kind": self.kind,
            "author_id": self.author_id,
            "message": self.message,
            "timestamp": self.timestamp,
            "file_hashes": dict(sorted(self.file_hashes.items())),
        }
        if self.hash_alg != DEFAULT_HASH_ALG:
            body["hash_alg"] = self.hash_alg
        if self.governance_update is not None:
            body["governance_update"] = self.governance_update
        return body

    def compute_hash(self) -> str:
        return hash_hex(canonical_json_bytes(self.core_body()), hash_alg=self.hash_alg)

    def with_maintainer_signature(self, maintainer_id: str, keypair: KeyPair) -> VcsCommit:
        chash = self.commit_hash or self.compute_hash()
        sig = sign_payload(self.core_body(), keypair.private_key_b64, sig_alg=keypair.sig_alg)
        sigs = dict(self.maintainer_signatures)
        sigs[maintainer_id] = {"sig_alg": keypair.sig_alg, "signature": sig}
        return VcsCommit(
            parent_hash=self.parent_hash,
            tree_root=self.tree_root,
            kind=self.kind,
            author_id=self.author_id,
            message=self.message,
            timestamp=self.timestamp,
            file_hashes=self.file_hashes,
            hash_alg=self.hash_alg,
            governance_update=self.governance_update,
            commit_hash=chash,
            maintainer_signatures=sigs,
            ci_attestations=self.ci_attestations,
        )

    def with_ci_attestation(self, att: CIAttestation) -> VcsCommit:
        return VcsCommit(
            parent_hash=self.parent_hash,
            tree_root=self.tree_root,
            kind=self.kind,
            author_id=self.author_id,
            message=self.message,
            timestamp=self.timestamp,
            file_hashes=self.file_hashes,
            hash_alg=self.hash_alg,
            governance_update=self.governance_update,
            commit_hash=self.commit_hash or self.compute_hash(),
            maintainer_signatures=self.maintainer_signatures,
            ci_attestations=self.ci_attestations + (att,),
        )

    def to_dict(self) -> dict[str, Any]:
        out = self.core_body()
        out["commit_hash"] = self.commit_hash or self.compute_hash()
        out["maintainer_signatures"] = dict(sorted(self.maintainer_signatures.items()))
        out["ci_attestations"] = [a.to_dict() for a in self.ci_attestations]
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VcsCommit:
        return cls(
            parent_hash=str(data["parent_hash"]).lower(),
            tree_root=str(data["tree_root"]).lower(),
            kind=str(data["kind"]),
            author_id=str(data["author_id"]),
            message=str(data["message"]),
            timestamp=int(data["timestamp"]),
            file_hashes={str(k): str(v).lower() for k, v in data["file_hashes"].items()},
            hash_alg=str(data.get("hash_alg", DEFAULT_HASH_ALG)).strip().lower(),
            governance_update=data.get("governance_update"),
            commit_hash=str(data.get("commit_hash", "")).lower(),
            maintainer_signatures=dict(data.get("maintainer_signatures", {})),
            ci_attestations=tuple(CIAttestation.from_dict(a) for a in data.get("ci_attestations", ())),
        )


def build_commit(
    files: dict[str, bytes],
    parent_hash: str,
    author_id: str,
    message: str,
    kind: str = "code",
    hash_alg: str = DEFAULT_HASH_ALG,
    governance_update: dict[str, Any] | None = None,
    now: int | None = None,
) -> VcsCommit:
    ok, findings = scan_source_tree_for_malware(files)
    if not ok:
        raise VcsError("Commit rejected by unbypassable malware gate: " + "; ".join(findings))
    ts = int(time.time()) if now is None else int(now)
    fhashes = {sanitize_relative_path(k): hash_hex(v, hash_alg=hash_alg) for k, v in sorted(files.items())}
    tree_root = compute_tree_root(files, hash_alg=hash_alg)
    draft = VcsCommit(
        parent_hash=parent_hash.lower(),
        tree_root=tree_root,
        kind=kind,
        author_id=author_id,
        message=message,
        timestamp=ts,
        file_hashes=fhashes,
        hash_alg=hash_alg,
        governance_update=governance_update,
    )
    return VcsCommit(
        parent_hash=draft.parent_hash,
        tree_root=draft.tree_root,
        kind=draft.kind,
        author_id=draft.author_id,
        message=draft.message,
        timestamp=draft.timestamp,
        file_hashes=draft.file_hashes,
        hash_alg=draft.hash_alg,
        governance_update=draft.governance_update,
        commit_hash=draft.compute_hash(),
    )


def verify_commit_against_governance(
    commit: VcsCommit,
    files: dict[str, bytes],
    governance: GovernanceState,
    expected_parent_hash: str,
    require_ci: bool = True,
) -> None:
    """Fail-closed verification of malware gate, commit integrity, M-of-N quorum, and K-of-M CI."""
    # 1. Unbypassable founder-proof malware scan on raw tree files
    ok, findings = scan_source_tree_for_malware(files)
    if not ok:
        raise VcsError("Commit rejected by unbypassable malware gate: " + "; ".join(findings))

    # 2. Parent chain & Merkle tree integrity
    if commit.parent_hash != expected_parent_hash.lower():
        raise VcsError(
            f"Parent mismatch: commit claims {commit.parent_hash[:12]}, branch tip is {expected_parent_hash[:12]}."
        )
    computed_root = compute_tree_root(files, hash_alg=commit.hash_alg)
    if computed_root != commit.tree_root:
        raise VcsError("Commit tree_root does not match supplied file contents.")
    computed_hash = commit.compute_hash()
    if commit.commit_hash != computed_hash:
        raise VcsError("Commit hash does not match canonical commit body.")
    for path_key, expected_digest in commit.file_hashes.items():
        if path_key not in files:
            raise VcsError(f"Missing file '{path_key}' referenced by commit.")
        if hash_hex(files[path_key], hash_alg=commit.hash_alg) != expected_digest:
            raise VcsError(f"File '{path_key}' digest mismatch.")

    # 3. M-of-N Maintainer Quorum vs P-vs-NP Autonomous ARSI Auto-Merge
    # Governance commits and edits to protected charter/CI files ALWAYS require M-of-N human quorum.
    touches_protected = any(
        p == pref or p.startswith(pref)
        for p in commit.file_hashes.keys()
        for pref in PROTECTED_GOVERNANCE_PREFIXES
    )
    autonomous_eligible = (
        commit.kind == "arsi_patch"
        and governance.allow_autonomous_arsi_merge
        and governance.ci_quorum_threshold >= 2
        and require_ci
        and not touches_protected
    )

    valid_maintainers: set[str] = set()
    body = commit.core_body()
    for mid, sig_obj in commit.maintainer_signatures.items():
        ident = governance.maintainers.get(mid)
        if ident is None:
            continue
        sig_alg = str(sig_obj.get("sig_alg", ident.sig_alg)).strip().lower()
        sig_b64 = str(sig_obj.get("signature", ""))
        if sig_alg != ident.sig_alg:
            continue
        try:
            if verify_payload(body, sig_b64, ident.public_key_b64, sig_alg=sig_alg):
                valid_maintainers.add(mid)
        except UnsupportedAlgorithmError:
            continue

    if not autonomous_eligible and len(valid_maintainers) < governance.quorum_threshold:
        reason_extra = " (protected governance/charter files always require human quorum)" if touches_protected else ""
        raise VcsError(
            f"Maintainer quorum not met: {len(valid_maintainers)} valid signatures < required {governance.quorum_threshold}{reason_extra}."
        )

    # 4. K-of-M Independent Decentralized CI Attestation verification (strict non-self-verification)
    if require_ci and governance.ci_quorum_threshold > 0:
        valid_verifiers: set[str] = set()
        for att in commit.ci_attestations:
            if att.commit_hash != commit.commit_hash:
                continue
            # Strict non-self-verification: commit author can NEVER verify their own commit
            if att.verifier_id == commit.author_id:
                continue
            v_ident = governance.ci_verifiers.get(att.verifier_id)
            if v_ident is None or att.sig_alg != v_ident.sig_alg:
                continue
            if not (
                att.malware_scan_passed
                and att.tests_passed
                and att.amorphous_passed
                and att.zero_regressions
                and att.tests_count >= att.baseline_tests_count
            ):
                continue
            try:
                if verify_payload(att.signable_payload(), att.signature, v_ident.public_key_b64, sig_alg=att.sig_alg):
                    valid_verifiers.add(att.verifier_id)
            except UnsupportedAlgorithmError:
                continue

        if len(valid_verifiers) < governance.ci_quorum_threshold:
            raise VcsError(
                f"Decentralized CI quorum not met: {len(valid_verifiers)} valid independent verifier attestations < required {governance.ci_quorum_threshold}."
            )


class HidingFaceVCS:
    """Durable, self-hosted P2P content-addressed VCS replacing centralized Git hosts."""

    def __init__(self, root: Path) -> None:
        self.root = root.expanduser().resolve()
        self.blobs_dir = self.root / "blobs"
        self.commits_dir = self.root / "commits"
        self.state_path = self.root / "state.json"
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.commits_dir.mkdir(parents=True, exist_ok=True)

    def is_initialized(self) -> bool:
        return self.state_path.is_file()

    def init_repo(self, governance: GovernanceState) -> None:
        if governance.quorum_threshold < 1 or governance.quorum_threshold > len(governance.maintainers):
            raise VcsError("quorum_threshold must be between 1 and number of maintainers.")
        gov_dict = governance.to_dict()
        payload = {
            "head": GENESIS_PARENT,
            "governance": gov_dict,
            "genesis_governance": gov_dict,
            "history": [],
        }
        with file_lock(self.state_path):
            atomic_write_text(self.state_path, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    def _read_state(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            raise VcsError("Decentralized VCS is not initialized yet.")
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    @property
    def head(self) -> str:
        return str(self._read_state()["head"])

    @property
    def governance(self) -> GovernanceState:
        return GovernanceState.from_dict(self._read_state()["governance"])

    @property
    def genesis_governance(self) -> GovernanceState:
        st = self._read_state()
        return GovernanceState.from_dict(st.get("genesis_governance") or st["governance"])

    def list_commits(self) -> list[str]:
        return list(self._read_state().get("history", []))

    def get_commit(self, commit_hash: str) -> VcsCommit:
        p = self.commits_dir / f"{commit_hash.lower()}.json"
        if not p.is_file():
            raise FileNotFoundError(f"Commit '{commit_hash}' not found.")
        return VcsCommit.from_dict(json.loads(p.read_text(encoding="utf-8")))

    def get_blob(self, digest: str) -> bytes:
        p = self.blobs_dir / digest.lower()
        if not p.is_file():
            raise FileNotFoundError(f"Blob '{digest}' not found.")
        return p.read_bytes()

    def apply_commit(self, commit: VcsCommit, files: dict[str, bytes]) -> str:
        """Verify and advance canonical `main` branch tip atomically."""
        with file_lock(self.state_path):
            state = self._read_state()
            gov = GovernanceState.from_dict(state["governance"])
            current_head = str(state["head"])
            is_genesis = current_head == GENESIS_PARENT

            verify_commit_against_governance(
                commit=commit,
                files=files,
                governance=gov,
                expected_parent_hash=current_head,
                require_ci=(not is_genesis),
            )

            # Persist blobs and commit record atomically
            for rel_path, content in files.items():
                digest = hash_hex(content, hash_alg=commit.hash_alg)
                blob_path = self.blobs_dir / digest
                if not blob_path.is_file():
                    atomic_write_bytes(blob_path, content)
            atomic_write_text(
                self.commits_dir / f"{commit.commit_hash}.json",
                json.dumps(commit.to_dict(), indent=2, sort_keys=True) + "\n",
            )

            # Apply quorum-verified governance updates (add/remove maintainers, CI verifiers, ARSI agents)
            new_gov = gov
            if commit.kind == "governance" and isinstance(commit.governance_update, dict):
                upd = commit.governance_update
                maintainers = dict(gov.maintainers)
                verifiers = dict(gov.ci_verifiers)
                agents = set(gov.approved_agent_roots)
                for m in upd.get("add_maintainers", []):
                    ki = KeyIdentity.from_dict(m)
                    maintainers[ki.actor_id] = ki
                for rem in upd.get("remove_maintainers", []):
                    maintainers.pop(str(rem), None)
                for v in upd.get("add_ci_verifiers", []):
                    ki = KeyIdentity.from_dict(v)
                    verifiers[ki.actor_id] = ki
                for rem_v in upd.get("remove_ci_verifiers", []):
                    verifiers.pop(str(rem_v), None)
                for ar in upd.get("approve_agent_roots", []):
                    agents.add(str(ar).lower())
                for rr in upd.get("revoke_agent_roots", []):
                    agents.discard(str(rr).lower())

                q_thr = int(upd.get("quorum_threshold", gov.quorum_threshold))
                ci_thr = int(upd.get("ci_quorum_threshold", gov.ci_quorum_threshold))
                if q_thr < 1 or q_thr > len(maintainers):
                    raise VcsError("Governance update would create an invalid maintainer quorum threshold.")
                if ci_thr < 0 or ci_thr > len(verifiers):
                    raise VcsError("Governance update would create an invalid CI quorum threshold.")
                new_gov = GovernanceState(
                    quorum_threshold=q_thr,
                    ci_quorum_threshold=ci_thr,
                    maintainers=maintainers,
                    ci_verifiers=verifiers,
                    approved_agent_roots=frozenset(agents),
                    allow_autonomous_arsi_merge=bool(
                        upd.get("allow_autonomous_arsi_merge", gov.allow_autonomous_arsi_merge)
                    ),
                )

            state["head"] = commit.commit_hash
            state["governance"] = new_gov.to_dict()
            state.setdefault("history", []).append(commit.commit_hash)
            atomic_write_text(self.state_path, json.dumps(state, indent=2, sort_keys=True) + "\n")
            return commit.commit_hash
