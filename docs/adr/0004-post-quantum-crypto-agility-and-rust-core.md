# ADR 0004: Post-Quantum Crypto-Agility, Policy Lattice, and Hybrid Rust Core

- **Status:** Accepted (v0.4.0)
- **Date:** 2026-12-10

## Context

Hiding Face must remain secure, verifiable, and legally adaptable over a
10-year horizon:

1. **Quantum threat to long-lived signatures and hashes:** Cryptographically
   relevant quantum computers threaten classical Ed25519 signatures and halve
   effective hash preimage security via Grover's algorithm.
2. **Fragmenting AI regulations:** Operators may need to satisfy multiple
   overlapping frameworks simultaneously (such as U.S. H.R. 11301 TRACE Act
   origin/category rules and EU AI Act Art. 51 `10^25` FLOPs GPAI thresholds)
   and verify compliance rulepack updates without trusting a central server.
3. **Runtime longevity and memory safety:** Python is the primary ecosystem
   for local AI developers (`llama.cpp`, Ollama, vLLM), while a compiled,
   memory-safe Rust core (`#![forbid(unsafe_code)]`) provides a zero-runtime
   static `hidf` binary that cannot break on interpreter upgrades.

## Decision

1. **Native NIST FIPS 204 Post-Quantum & Hybrid Signatures:**
   Support `ed25519` (default for compact v1 payloads), native NIST FIPS 204
   `ml-dsa-65`, and hybrid `ed25519+ml-dsa-65` (fixed-width concatenation
   requiring both classical and lattice verification) alongside a pluggable
   `register_signature_algorithm` seam for future schemes (such as SLH-DSA).
2. **Crypto-Agile Hashing & Fail-Closed Versioning:**
   Support `sha256`, `sha3_256`, `blake2b`, `sha512`, and `sha3_512` for
   Merkle trees and blinded commitments. Bind non-default `hash_alg` and
   `sig_alg` into `signable_payload()` to block downgrade attacks, and fail
   closed on unknown algorithms or `schema_version` major != `1`.
3. **Strictest-Wins Policy Lattice & Signed Rulepacks:**
   Provide `compose_policies` (commutative, idempotent lattice join) plus
   cryptographically signed policy JSON (`sign_policy_dict` /
   `verify_policy_signature`) and durable `RevocationList` checks across
   tokens, IAP issuer keys, and model publishers.
4. **Hybrid Rust Core + Python SDK Verified by Conformance Vectors:**
   Ship `rust/` (`hidingface-core` crate + standalone `hidf` binary with
   `#![forbid(unsafe_code)]`, `ed25519-dalek`, and `fips204`) alongside the
   Python SDK (`src/hidingface/` backed by `cryptography` / OpenSSL 3.5).
   Enforce byte-for-byte parity in CI via `spec/conformance_v1.json`.

## Consequences

- Python AI developers keep zero-friction `InferenceBackend` and SDK hooks
  with a single runtime dependency (`cryptography`).
- Security-sensitive operators gain a standalone memory-safe Rust `hidf`
  binary that independently verifies Python/OpenSSL ML-DSA-65 artifacts,
  composed policies, and Merkle roots.
- Header size budgets increase cleanly from 8 KiB to 16 KiB (32 KiB total
  HTTP header cap) to carry real ML-DSA-65 and hybrid signatures over wire
  headers.
