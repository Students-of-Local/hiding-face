# ADR-0002: Content-Addressed Merkle Swarms and Fail-Closed Format Safety

- **Status:** Accepted
- **Date:** 2026-12-10

## Context

AI weight files are multi-gigabyte binary artifacts often shared across
untrusted mirrors and peers. Legacy PyTorch pickle formats execute
arbitrary Python code on load, and naive single-pass hashing can exhaust
RAM on large checkpoints.

## Decision

1. Content-address all chunks by SHA-256 under a domain-separated binary
   Merkle root (`0x00` leaf, `0x01` interior), streaming file hashes in
   constant `O(chunk_size)` memory.
2. Quarantine any peer returning mismatched bytes immediately and retry
   from honest peers discovered via Peer Exchange (`/v1/peers`).
3. Block unsafe serialization formats (`.pkl`, `.pt`, `.pth`, `.ckpt`,
   `.bin`, raw pickle headers, and PyTorch ZIP archives containing
   `.pkl`) plus symlinks and path traversal by default.
4. Persist chunks, manifests, registries, and ledgers using `fsync` +
   atomic `os.replace` and advisory file locks (`fcntl.flock`).

## Consequences

- Clients can safely pull from untrusted peers, HTTPS mirrors, or
  caching relays without trusting them for integrity.
- Local state survives sudden crashes and concurrent process access.
