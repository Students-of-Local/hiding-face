# Architecture

Hiding Face separates AI model distribution into four orthogonal layers
so identity verification never touches model weights or peer logs.

## 1. Content-Addressed Store (`hidingface.store`)

When a publisher packs a model directory or weight file:

1. `security.inspect_weight_file_safety` scans every file by extension
   and magic bytes, rejecting Python pickle headers (`0x80 0x02..0x05`)
   and PyTorch ZIP archives containing `.pkl` entries.
2. Each safe file is split into fixed-size chunks (default 1 MiB) and
   stored at `chunks/<sha256[:2]>/<sha256>`.
3. `crypto.compute_merkle_root` computes a domain-separated binary
   SHA-256 Merkle root (`0x00 || leaf` for leaves, `0x01 || left || right`
   for interior nodes).
4. The manifest (`.hfm.json`) records metadata, file entries, chunk
   hashes, and an optional Ed25519 publisher signature.

## 2. Adaptive Policy Engine (`hidingface.policy`)

`evaluate_manifest` classifies every model purely from its manifest and
an active JSON rulepack:

- `open`: Below capability thresholds and outside covered origins and
  categories. Transfers require no attestation and write no PII.
- `covered`: Meets or exceeds a threshold, originates in a covered
  jurisdiction, carries a covered category tag, or lacks required
  metadata under fail-closed mode. Requires a verified
  `ComplianceAttestationToken`.
- `blocked`: Contains unsafe weight formats, or is refused locally by a
  policy such as `open-local-only`.

## 3. Zero-PII Attestations and Ledger (`hidingface.attestation`)

A regulated Identity Attestation Provider (IAP) verifies a user off-band
and mints a short-lived Ed25519 `ComplianceAttestationToken` containing:

- `token_id`: unique random identifier
- `issuer_id` and `key_id`: public key lookup in `TrustedIssuerRegistry`
- `assurance_level`: `kyc_l1`, `kyc_l2`, or `institutional`
- `jurisdiction_cleared`: boolean clearance flag
- `subject_commitment`: SHA-256 over a fresh 32-byte salt and the
  off-band subject handle (unlinkable across transfers)
- `scopes`, `issued_at`, `expires_at`, and `signature`

Peers verify the token offline without contacting the IAP. For covered
transfers, the peer appends an entry to `state/receipts.jsonl` chained
by `prev_hash -> entry_hash`. No personal data enters the ledger.

## 4. Decentralized P2P Swarm (`hidingface.swarm`)

- `SwarmNode` serves `/v1/health`, `/v1/peers`, `/v1/models`,
  `/v1/manifests/{ref}`, and `/v1/chunks/{merkle_root}/{chunk_sha256}`.
- Chunk requests for `covered` models without a valid `X-HidingFace-Attestation`
  header receive HTTP `403` and zero weight bytes.
- `SwarmClient` expands seed peers via Peer Exchange (`/v1/peers`),
  fetches chunks in parallel across peers, verifies every chunk hash on
  arrival, quarantines any peer returning invalid bytes, and retries
  from honest peers.
- Optional `--proxy socks5h://127.0.0.1:9050` routes connections through
  Tor or any RFC 1928 SOCKS5h proxy with remote DNS resolution.
