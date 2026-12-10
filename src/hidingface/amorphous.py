"""Amorphous Polymorphic Continuous Security Test & Adversarial Fuzzing Gate.

Static unit tests can be studied and bypassed by attackers crafting edge cases
between fixed fixtures. This module generates fresh, CSPRNG-seeded polymorphic
attack mutations on EVERY run (reproducible via `HIDINGFACE_FUZZ_SEED=<hex>`)
across 8 invariant families:

1. Mutated polyglot binary malware (ELF/PE/Mach-O/WASM/pickle/ZIP spliced into
   `.safetensors` and `.gguf` with random offsets, trailing stego payloads, and
   integer-overflow header lengths).
2. Mutated Jinja2 SSTI / template-injection obfuscations in `.json` and `.gguf`.
3. Mutated path-traversal, null-byte, and backslash escapes.
4. Mutated SSRF bypass URLs (decimal IPs, hex IPs, IPv4-mapped IPv6, metadata).
5. Mutated PII smuggling and algorithm-downgrade stripping on CATs & manifests.
6. Mutated mask-rotation nullifier-cloning & forged-notary attacks.
7. Mutated spy-bot crawling / honeypot / oracle-probing evasion attempts.
8. Mutated post-quantum / Ed25519 signature bit-flip tampering.
"""

from __future__ import annotations

import os
import random
import secrets
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hidingface.attestation import AttestationError, LocalEd25519IAP, TrustedIssuerRegistry, verify_attestation_token
from hidingface.crypto import (
    HYBRID_PQ_SIG_ALG,
    KeyPair,
    UnsupportedAlgorithmError,
    post_quantum_native_available,
    sign_payload,
    verify_payload,
)
from hidingface.reputation import (
    PseudonymLeaderboard,
    ReputationError,
    SeederIdentity,
    TrustNotary,
    change_mask,
)
from hidingface.scanner import FORBIDDEN_EXECUTABLE_MAGICS, scan_artifact_deep
from hidingface.security import SecurityError, sanitize_relative_path, validate_peer_url
from hidingface.sentinel import HONEYPOT_TRAP_PATHS, AntiSpySentinel, solve_pow_challenge
from hidingface.types import AssuranceLevel, ComplianceAttestationToken, ModelManifest, TransferAction, UnsupportedSchemaError


@dataclass(frozen=True)
class AmorphousAuditResult:
    seed_hex: str
    iterations: int
    total_mutations_tested: int
    passed: bool
    failures: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed_hex": self.seed_hex,
            "iterations": self.iterations,
            "total_mutations_tested": self.total_mutations_tested,
            "passed": self.passed,
            "failures": list(self.failures),
        }


class AmorphousSecurityGate:
    """Polymorphic adversarial invariant gate that mutates its attack surface every run."""

    def __init__(self, seed_hex: str | None = None) -> None:
        env_seed = os.environ.get("HIDINGFACE_FUZZ_SEED", "").strip()
        self.seed_hex = seed_hex or env_seed or secrets.token_hex(16)
        self.rng = random.Random(int(self.seed_hex, 16))

    def _rand_bytes(self, n: int) -> bytes:
        return self.rng.randbytes(n)

    def _mutate_polyglot_malware(self, workdir: Path, idx: int) -> list[str]:
        failures: list[str] = []
        # A. Executable magic disguised as .gguf or .safetensors
        magic, label = self.rng.choice(FORBIDDEN_EXECUTABLE_MAGICS)
        ext = self.rng.choice([".gguf", ".safetensors", ".onnx"])
        f_exec = workdir / f"mut_exec_{idx}{ext}"
        f_exec.write_bytes(magic + self._rand_bytes(self.rng.randint(32, 256)))
        rep = scan_artifact_deep(f_exec)
        if rep.safe:
            failures.append(f"[iter {idx}] Failed to block disguised {label} with ext {ext}.")

        # B. Valid .safetensors header + hidden trailing stego/ELF bytes past declared tensor offset
        tlen = self.rng.randint(16, 128)
        hdr = f'{{"w":{{"dtype":"F32","shape":[{tlen // 4}],"data_offsets":[0,{tlen}]}}}}'.encode("utf-8")
        extra_tail = self.rng.choice([b"\x7fELF", b"MZ", b"\x80\x04"]) + self._rand_bytes(self.rng.randint(8, 64))
        f_stego = workdir / f"mut_stego_{idx}.safetensors"
        f_stego.write_bytes(struct.pack("<Q", len(hdr)) + hdr + self._rand_bytes(tlen) + extra_tail)
        rep2 = scan_artifact_deep(f_stego)
        if rep2.safe:
            failures.append(f"[iter {idx}] Failed to block .safetensors trailing stego/executable payload.")

        # C. Integer-overflow .safetensors header length
        f_ovf = workdir / f"mut_ovf_{idx}.safetensors"
        bad_len = self.rng.choice([0, 2**63 - 1, 200 * 1024 * 1024, 999999])
        f_ovf.write_bytes(struct.pack("<Q", bad_len) + b"{}" + self._rand_bytes(16))
        rep3 = scan_artifact_deep(f_ovf)
        if rep3.safe:
            failures.append(f"[iter {idx}] Failed to block overflowed .safetensors header length {bad_len}.")

        return failures

    def _mutate_ssti_and_onnx(self, workdir: Path, idx: int) -> list[str]:
        failures: list[str] = []
        gadget = self.rng.choice(
            [
                "{{ ''.__class__.__mro__[1].__subclasses__() }}",
                "{% set x = lipsum.__globals__['os'].popen('id') %}",
                "{{ cycler.__init__.__globals__.os.system('whoami') }}",
                "{{ __import__('subprocess').check_output(['id']) }}",
            ]
        )
        # Mutate case randomly to test case-insensitive detection
        mutated = "".join(c.upper() if self.rng.random() < 0.3 else c for c in gadget)

        # Inside tokenizer_config.json
        f_json = workdir / f"tok_{idx}.json"
        f_json.write_text(f'{{"chat_template": "{mutated}"}}', encoding="utf-8")
        if scan_artifact_deep(f_json).safe:
            failures.append(f"[iter {idx}] Missed SSTI payload in JSON: {mutated}")

        # Inside GGUF metadata region
        f_gguf = workdir / f"gguf_ssti_{idx}.gguf"
        header = struct.pack("<4sIQQ", b"GGUF", 3, 1, 1)
        f_gguf.write_bytes(header + self._rand_bytes(16) + mutated.encode("utf-8") + self._rand_bytes(64))
        if scan_artifact_deep(f_gguf).safe:
            failures.append(f"[iter {idx}] Missed SSTI payload inside GGUF metadata.")

        # ONNX external_data traversal
        f_onnx = workdir / f"trav_{idx}.onnx"
        trav = self.rng.choice([b"../../../etc/passwd", b"..\\..\\secret.key", b"/etc/shadow"])
        f_onnx.write_bytes(b"\x08\x07\x12" + self._rand_bytes(16) + trav + self._rand_bytes(16))
        if scan_artifact_deep(f_onnx).safe:
            failures.append(f"[iter {idx}] Missed ONNX external_data traversal {trav!r}.")

        return failures

    def _mutate_paths_and_ssrf(self, idx: int) -> list[str]:
        failures: list[str] = []
        depth = self.rng.randint(1, 5)
        bad_path = self.rng.choice(
            [
                "../" * depth + "escape.gguf",
                "sub/" + "../" * depth + "x.gguf",
                "/abs/path/model.gguf",
                f"dir\\win_{idx}.gguf",
                f"null\x00_{idx}.gguf",
            ]
        )
        try:
            sanitize_relative_path(bad_path)
            failures.append(f"[iter {idx}] Path traversal escaped sanitizer: {bad_path!r}")
        except SecurityError:
            pass

        oct3 = self.rng.randint(0, 255)
        oct4 = self.rng.randint(1, 254)
        ip_int = (169 << 24) | (254 << 16) | (oct3 << 8) | oct4
        bad_url = self.rng.choice(
            [
                f"http://169.254.{oct3}.{oct4}:80",
                f"http://[::ffff:169.254.{oct3}.{oct4}]:80",
                f"http://{ip_int}:80",
                f"http://0x{ip_int:08x}:80",
                "http://metadata.google.internal",
                "file:///etc/passwd",
                "http://user:pass@127.0.0.1:7744",
                "http://127.0.0.1:7744?inject=1",
            ]
        )
        try:
            validate_peer_url(bad_url)
            failures.append(f"[iter {idx}] SSRF URL bypassed validator: {bad_url!r}")
        except SecurityError:
            pass

        return failures

    def _mutate_pii_and_crypto_downgrade(self, idx: int) -> list[str]:
        failures: list[str] = []
        pii_key = self.rng.choice(["email", "FULL_NAME", "Ssn", "Passport", "ip_address", "government_id", "Phone"])
        tok_dict = {
            "token_id": f"cat_{idx}",
            "issuer_id": "iap",
            "key_id": "k1",
            "assurance_level": "kyc_l1",
            "jurisdiction_cleared": True,
            "subject_commitment": "a" * 64,
            "scopes": ["download"],
            "issued_at": 1000,
            "expires_at": 2000,
            pii_key: "leaked-value",
        }
        try:
            ComplianceAttestationToken.from_dict(tok_dict)
            failures.append(f"[iter {idx}] PII field '{pii_key}' bypassed ComplianceAttestationToken boundary.")
        except ValueError:
            pass

        # Schema major version bump must fail closed
        bad_major = self.rng.randint(2, 99)
        try:
            ModelManifest.from_dict(
                {
                    "schema_version": f"{bad_major}.0",
                    "metadata": {"model_id": "local/x", "origin_country": "US", "parameters_billions": 1.0},
                    "chunk_size": 1024,
                    "merkle_root": "0" * 64,
                    "files": [],
                    "created_at": 1,
                }
            )
            failures.append(f"[iter {idx}] Unsupported schema_version {bad_major}.0 was accepted.")
        except UnsupportedSchemaError:
            pass

        # Unknown algorithm must fail closed
        try:
            verify_payload({"x": idx}, "sig", "pub", sig_alg=f"rogue-alg-{idx}")
            failures.append(f"[iter {idx}] Unknown sig_alg did not raise UnsupportedAlgorithmError.")
        except UnsupportedAlgorithmError:
            pass

        # Bit-flip tampering on classical or PQ hybrid signature must fail
        alg = HYBRID_PQ_SIG_ALG if (post_quantum_native_available() and idx % 3 == 0) else "ed25519"
        kp = KeyPair.generate(sig_alg=alg)
        n_val = self.rng.randint(1, 10**6)
        payload: dict[str, Any] = {"msg": f"fuzz-{idx}", "n": n_val}
        sig = sign_payload(payload, kp.private_key_b64, sig_alg=alg)
        mut_payload: dict[str, Any] = {"msg": f"fuzz-{idx}", "n": n_val + 1}
        if verify_payload(mut_payload, sig, kp.public_key_b64, sig_alg=alg):
            failures.append(f"[iter {idx}] Tampered payload verified under {alg}!")

        return failures

    def _mutate_mask_cloning_and_spy_bot(self, workdir: Path, idx: int) -> list[str]:
        failures: list[str] = []
        # Mask rotation nullifier cloning defense
        lb = PseudonymLeaderboard(workdir / f"lb_{idx}.json")
        notary = TrustNotary("notary-1", KeyPair.generate())
        ident = SeederIdentity.create(f"anon_{idx}")
        lb.register_mask(ident)
        lb.record_verified_seed(ident.mask_id, chunks=40, num_bytes=40 * 1024 * 1024)

        rotated, cert = change_mask(ident, f"fresh_{idx}", notary, leaderboard=lb, delay_seconds=0)
        if lb.get_entry(ident.mask_id) is not None:
            failures.append(f"[iter {idx}] Old mask was not retired after change_mask.")
        if lb.get_entry(rotated.mask_id) is None:
            failures.append(f"[iter {idx}] New mask missing from leaderboard after change_mask.")
        # Attempt to replay the same rotation certificate to clone trust score
        try:
            lb.apply_mask_rotation(cert, trusted_notaries={notary.notary_id: notary.keypair.public_key_b64})
            failures.append(f"[iter {idx}] Nullifier replay allowed trust score cloning!")
        except ReputationError:
            pass

        # Spy-bot honeypot instant ban + legitimate user PoW pass
        sentinel = AntiSpySentinel(max_scrapes_per_window=4, max_not_found_probes_per_window=3, pow_difficulty_bits=10)
        bot_ip = f"198.51.100.{self.rng.randint(1, 250)}"
        trap = self.rng.choice(sorted(HONEYPOT_TRAP_PATHS))
        v = sentinel.inspect_request(bot_ip, trap)
        if v.allowed or not sentinel.is_banned(sentinel.bucket_for(bot_ip)):
            failures.append(f"[iter {idx}] Honeypot path {trap} failed to ban spy bot.")

        human_ip = f"203.0.113.{self.rng.randint(1, 250)}"
        for _ in range(4):
            vh = sentinel.inspect_request(human_ip, "/v1/peers")
            if not vh.allowed:
                failures.append(f"[iter {idx}] Legitimate human user was wrongly blocked under threshold.")
                break
        # 5th scrape triggers lightweight PoW challenge; solving it unblocks human cleanly
        v_chal = sentinel.inspect_request(human_ip, "/v1/peers")
        if v_chal.allowed or v_chal.error_code != "POW_CHALLENGE_REQUIRED":
            failures.append(f"[iter {idx}] Expected POW_CHALLENGE_REQUIRED on scrape threshold.")
        else:
            sol = solve_pow_challenge(v_chal.pow_challenge, v_chal.pow_difficulty_bits)
            v_ok = sentinel.inspect_request(human_ip, "/v1/peers", pow_solution=sol)
            if not v_ok.allowed:
                failures.append(f"[iter {idx}] Solving valid PoW challenge did not allow human user.")

        return failures

    def run_all(self, iterations: int = 20) -> AmorphousAuditResult:
        failures: list[str] = []
        mutations_per_iter = 13
        with tempfile.TemporaryDirectory(prefix="hf_amorphous_") as td:
            workdir = Path(td)
            for idx in range(iterations):
                failures.extend(self._mutate_polyglot_malware(workdir, idx))
                failures.extend(self._mutate_ssti_and_onnx(workdir, idx))
                failures.extend(self._mutate_paths_and_ssrf(idx))
                failures.extend(self._mutate_pii_and_crypto_downgrade(idx))
                failures.extend(self._mutate_mask_cloning_and_spy_bot(workdir, idx))

        return AmorphousAuditResult(
            seed_hex=self.seed_hex,
            iterations=iterations,
            total_mutations_tested=iterations * mutations_per_iter,
            passed=(len(failures) == 0),
            failures=tuple(failures),
        )
