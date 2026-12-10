# Hiding Face Wire Protocol Specification (v1)

This specification defines the exact HTTP/1.1, cryptographic, post-quantum,
and JSON contracts for **Hiding Face Protocol v1** so implementations in
Python (`src/hidingface/`), Rust (`rust/`), Go, TypeScript, or Swift
interoperate byte-for-byte.

Cross-language conformance vectors live in [spec/conformance_v1.json](../spec/conformance_v1.json)
and are verified in CI by both Python `pytest` and Rust `cargo test`.

## 1. Transport, Privacy, and Versioning

- **Transport:** HTTP/1.1 over TCP or TLS 1.2+ (`http://` or `https://`;
  TLS 1.3 with hybrid `X25519MLKEM768` negotiated automatically on OpenSSL
  3.5+ servers), directly or tunneled over RFC 1928 SOCKS5h (`ATYP=0x03`
  remote DNS resolution, compatible with Tor `.onion` services).
- **Anti-fingerprinting:** Clients send neutral `User-Agent: HidingFace/1`
  and shuffle missing chunk download order across peers. Servers log zero
  client IPs, zero prompts, and return sanitized error codes with zero stack
  or filesystem path leakage.
- **Chunked transfer encoding:** Clients MUST support both `Content-Length`
  and RFC 9112 `Transfer-Encoding: chunked` responses so peers work behind
  Nginx, Caddy, Cloudflare, and caching relays.
- **Standard response headers:**
  - `X-HidingFace-Protocol: 1`
  - `X-Content-Type-Options: nosniff`
  - `Cache-Control: no-store`
- **Schema compatibility:** Manifests carry `schema_version` (`"<major>.<minor>"`).
  Protocol v1 implementations MUST accept `1.x` minor updates (ignoring
  unknown non-PII fields) and MUST fail closed on any major version != `1`.

## 2. Canonical Serialization and Crypto-Agility

- **Canonical JSON:** UTF-8 JSON with sorted object keys, zero whitespace
  separators (`","`, `":"`), and ASCII escaping (`ensure_ascii=true`).
- **Hash Algorithms (`hash_alg`):**
  - Default: `sha256` (256-bit / 64 hex chars)
  - Optional agile / post-quantum: `sha3_256` (64 hex), `blake2b` (256-bit /
    64 hex), `sha512` (128 hex), `sha3_512` (128 hex; 256-bit PQ preimage
    security under Grover's algorithm).
  - Unknown `hash_alg` MUST fail closed (`UNSUPPORTED_ALGORITHM`).
- **Signature Algorithms (`sig_alg`):**
  - `ed25519` (default): raw 32-byte private key, 32-byte public key, 64-byte
    signature, base64-encoded.
  - `ml-dsa-65` (NIST FIPS 204 Pure ML-DSA-65, empty context `""`): raw
    32-byte seed, 1,952-byte public key, 3,309-byte signature, base64-encoded.
  - `ed25519+ml-dsa-65` (Hybrid classical + post-quantum): exact fixed-width
    concatenation `ed25519 || ml-dsa-65` (64-byte private seed pair, 1,984-byte
    public key, 3,373-byte signature). Both signatures MUST verify.
  - Non-default `hash_alg` and `sig_alg` are bound inside `signable_payload()`
    to prevent algorithm-downgrade stripping. Unknown `sig_alg` MUST fail closed.
- **Domain-Separated Binary Merkle Tree:**
  - Leaf hash: `H(0x00 || raw_chunk_digest_bytes)`
  - Interior node: `H(0x01 || left_bytes || right_bytes)` (odd tail duplicated)
  - Empty tree: `H("hidingface:merkle:empty")`
- **Blinded Subject Commitment:**
  `H("hidingface:subject:v1:" || 32_random_salt_bytes || ":" || subject_handle)`
  producing a 64-char (`sha256`/`sha3_256`/`blake2b`) or 128-char (`sha512`/`sha3_512`)
  hex digest.

## 3. Headers

| Header | Max Decoded Size | Encoding | Purpose |
| --- | --- | --- | --- |
| `X-HidingFace-Protocol` | 16 B | ASCII integer (`1`) | Wire protocol version |
| `X-HidingFace-Attestation` | 16 KiB | URL-safe base64 canonical JSON | Zero-PII `ComplianceAttestationToken` (sized for ML-DSA-65 and hybrid PQ tokens) |
| `X-HidingFace-Payment-Proof` | 16 KiB | URL-safe base64 canonical JSON | `CryptoPaymentProof` (`onchain_tx` or `signed_voucher`) for HTTP 402 inference |
| `X-HidingFace-Seeder-Proof` | 16 KiB | URL-safe base64 canonical JSON | Short-lived signed `SeederMaskProof` proving verified seeder trust for anti-leech priority |
| `X-HidingFace-PoW-Solution` | 64 B | ASCII hex nonce | Lightweight SHA-256 hashcash solution answering `429 POW_CHALLENGE_REQUIRED` |
| `X-HidingFace-Encrypted` | 1 B | ASCII `1` | Marks request/response body as Hybrid `X25519+ML-KEM-768` + `AES-256-GCM` E2EE envelope |

HTTP request header budget is 32 KiB to accommodate combined post-quantum
attestation and payment headers cleanly.

## 4. Swarm Endpoints (`SwarmNode`)

| Method | Route | Response |
| --- | --- | --- |
| `GET` | `/v1/health` | `200` node status, `policy_id`, counts, `zero_pii_logging: true` |
| `GET` | `/v1/capabilities` | `200` `protocol_versions`, `schema_major`, `hash_algorithms`, `signature_algorithms`, `post_quantum_native`, `policy_id`, `revocation_enforced` |
| `GET` | `/v1/peers` | `200` `{"peers": ["https://..."]}` for decentralized PEX |
| `GET` | `/v1/leaderboard` | `200` zero-PII ranked pseudonymous seeder trust leaderboard |
| `GET` | `/v1/vcs/head` | `200` decentralized VCS branch tip, commit count, and M-of-N governance state |
| `GET` | `/v1/compute/offers` | `200` signed bounded GPU/LoRA/CI compute slice offers |
| `GET` | `/v1/arsi/tasks` | `200` decentralized P-vs-NP ARSI self-improvement task board |
| `GET` | `/v1/catalog` | `200` auto-grouped model/quant/LoRA families sectioned into `standardized_verified`, `community_trusted`, `untrusted_custom`, and `quarantined_slashed` |
| `GET` | `/v1/swarms` | `200` active formed E2EE swarms (metadata only; zero plaintext messages or traces) |
| `GET` | `/v1/models` | `200` catalog with `merkle_root`, `tier`, `attestation_required` |
| `GET` | `/v1/manifests/{ref}` | `200` signed `.hfm.json` manifest by `merkle_root` or `model_id` |
| `GET` | `/v1/chunks/{merkle_root}/{chunk_sha256}` | `200` raw chunk bytes (`403` if `covered` without valid non-revoked CAT) |
| `GET` | `/v1/ci/info` | `200` verifier ID, signing key, and Hybrid PQ KEM public key (`x25519+ml-kem-768`) |
| `POST` | `/v1/ci/verify` | `200` sealed `EncryptedEnvelope` containing Hybrid PQ `CIAttestation` (`426` on plaintext, `503` when paused) |
| `GET` | `/v1/vcs/head` | `200` decentralized VCS tip, full commit history, current & genesis governance |
| `GET` | `/v1/vcs/commits/{commit_hash}` | `200` signed `VcsCommit` JSON with M-of-N maintainer signatures and K-of-M CI attestations |
| `GET` | `/v1/vcs/blobs/{digest}` | `200` raw content-addressed source blob bytes |
| `POST` | `/v1/swarms/relay` | `200` zero-knowledge blind relay accepting ciphertext-only `EncryptedSwarmMessage` envelopes |
| `GET` | `/v1/swarms/relay/{swarm_id}` | `200` ciphertext-only relayed messages for `swarm_id` (relay holds zero group keys) |
| `GET` | `/v1/gossip/peers` | `200` live cryptographically signed `SignedPeerAnnouncement` records |
| `POST` | `/v1/gossip/peers` | `200` verify and merge signed peer announcements (rejects forged, expired, or stale-`seq` records) |

## 5. P2P Inference Endpoints (`InferenceNode`)

| Method | Route | Response |
| --- | --- | --- |
| `GET` | `/v1/inference/health` | `200` status, `provider_public_key`, pricing schedule |
| `GET` | `/v1/inference/capabilities` | `200` protocol/schema versions, hash & signature algorithms, `post_quantum_native`, payment methods, supported assets & EVM chain IDs, `revocation_enforced` |
| `GET` | `/v1/inference/models` | `200` hosted models with `merkle_root`, tier, pricing |
| `POST` | `/v1/inference/quote` | `200` signed `InferenceInvoice` with `eip681_uri` |
| `POST` | `/v1/inference/completions` | `200` completion (`403` on missing/invalid/revoked CAT, `402` on missing/invalid/replayed payment) |

## 6. Stable Error Codes (`ErrorCode`)

Every non-200 JSON response returns `{"error": "<CODE>", ...}` using these
stable identifiers:

`COMPLIANCE_ATTESTATION_REQUIRED`, `ATTESTATION_INVALID`,
`POLICY_BLOCKED`, `PAYMENT_REQUIRED`, `PAYMENT_INVALID`,
`MANIFEST_NOT_FOUND`, `MODEL_NOT_FOUND`, `CHUNK_NOT_IN_MANIFEST`,
`CHUNK_MISSING`, `INVALID_REQUEST`, `PAYLOAD_TOO_LARGE`,
`UNSUPPORTED_ALGORITHM`, `UNSUPPORTED_SCHEMA`, `REVOKED`,
`SPY_BOT_BLOCKED`, `POW_CHALLENGE_REQUIRED`, `LEECH_THROTTLED`,
`NODE_PAUSED`, `ENCRYPTION_REQUIRED`,
`ROUTE_NOT_FOUND`, `METHOD_NOT_ALLOWED`, `INTERNAL_ERROR`.
