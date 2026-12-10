# Hiding Face Wire Protocol Specification (v1)

This specification defines the exact HTTP/1.1, cryptographic, and JSON
contracts for **Hiding Face Protocol v1** so clients and servers written
in Python, Rust, Go, TypeScript, or Swift interoperate cleanly.

## 1. Transport and Versioning

- Transport: HTTP/1.1 over TCP or TLS (`http://` or `https://`), directly
  or tunneled over RFC 1928 SOCKS5h (`ATYP=0x03` remote DNS resolution).
- Clients MUST support both `Content-Length` and RFC 9112
  `Transfer-Encoding: chunked` responses so peers work behind Nginx,
  Caddy, Cloudflare, and caching relays.
- Every server response sets:
  - `X-HidingFace-Protocol: 1`
  - `X-Content-Type-Options: nosniff`
  - `Cache-Control: no-store`

## 2. Canonical Serialization and Cryptography

- **Canonical JSON:** UTF-8 JSON with sorted object keys, zero whitespace
  separators (`","`, `":"`), and `ensure_ascii=true`.
- **Signatures:** Raw Ed25519 over canonical JSON bytes, base64-encoded.
- **Merkle Tree:** Domain-separated binary SHA-256:
  - Leaf hash: `SHA256(0x00 || raw_chunk_sha256_bytes)`
  - Interior node: `SHA256(0x01 || left_bytes || right_bytes)` (odd tail
    duplicated)
  - Empty tree: `SHA256("hidingface:merkle:empty")`
- **Blinded Subject Commitment:**
  `SHA256("hidingface:subject:v1:" || 32_random_salt_bytes || ":" || subject_handle)`

## 3. Headers

| Header | Encoding | Purpose |
| --- | --- | --- |
| `X-HidingFace-Protocol` | ASCII integer (`1`) | Wire protocol version |
| `X-HidingFace-Attestation` | URL-safe base64 canonical JSON | Zero-PII `ComplianceAttestationToken` for `covered` artifacts |
| `X-HidingFace-Payment-Proof` | URL-safe base64 canonical JSON | `CryptoPaymentProof` (`onchain_tx` or `signed_voucher`) for HTTP 402 inference |

## 4. Swarm Endpoints (`SwarmNode`)

| Method | Route | Response |
| --- | --- | --- |
| `GET` | `/v1/health` | `200` node status, `policy_id`, counts, `zero_pii_logging: true` |
| `GET` | `/v1/peers` | `200` `{"peers": ["https://..."]}` for decentralized PEX |
| `GET` | `/v1/models` | `200` catalog with `merkle_root`, `tier`, `attestation_required` |
| `GET` | `/v1/manifests/{ref}` | `200` signed `.hfm.json` manifest by `merkle_root` or `model_id` |
| `GET` | `/v1/chunks/{merkle_root}/{chunk_sha256}` | `200` raw chunk bytes (`403` if `covered` without valid CAT) |

## 5. P2P Inference Endpoints (`InferenceNode`)

| Method | Route | Response |
| --- | --- | --- |
| `GET` | `/v1/inference/health` | `200` status, `provider_public_key`, pricing schedule |
| `GET` | `/v1/inference/models` | `200` hosted models with `merkle_root`, tier, pricing |
| `POST` | `/v1/inference/quote` | `200` Ed25519-signed `InferenceInvoice` with `eip681_uri` |
| `POST` | `/v1/inference/completions` | `200` completion (`403` on missing/invalid CAT, `402` on missing/invalid/replayed payment) |

## 6. Stable Error Codes (`ErrorCode`)

Every non-200 JSON response returns `{"error": "<CODE>", ...}` using
these stable identifiers:

`COMPLIANCE_ATTESTATION_REQUIRED`, `ATTESTATION_INVALID`,
`POLICY_BLOCKED`, `PAYMENT_REQUIRED`, `PAYMENT_INVALID`,
`MANIFEST_NOT_FOUND`, `MODEL_NOT_FOUND`, `CHUNK_NOT_IN_MANIFEST`,
`CHUNK_MISSING`, `INVALID_REQUEST`, `PAYLOAD_TOO_LARGE`,
`ROUTE_NOT_FOUND`, `METHOD_NOT_ALLOWED`, `INTERNAL_ERROR`.
