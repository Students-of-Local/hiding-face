# Security Policy

## Reporting a Vulnerability

Report security bugs privately using GitHub Security Advisories on
`Students-of-Local/hiding-face`. Do not open a public issue for an
unpatched vulnerability.

Include a minimal reproduction script, the affected module and version,
and the security boundary bypassed. We target an initial response within
72 hours.

## Security Boundaries

Hiding Face enforces five defense-in-depth invariants:

1. **Audited cryptography only.** Signatures use Ed25519 from the
   Python `cryptography` package. Chunk integrity and Merkle trees use
   domain-separated SHA-256. No bespoke encryption or hash primitives.
2. **Zero-trust peer transfers.** Every downloaded chunk is hashed and
   verified against the manifest's SHA-256 digest and Merkle root before
   it is persisted or assembled. Peers returning mismatched bytes are
   quarantined automatically.
3. **Pickle-bomb and path-traversal defense.** Packing and verification
   reject unsafe serialization formats (`.pkl`, `.pt`, `.pth`, `.ckpt`,
   `.bin`, and ZIP archives containing `.pkl` payloads) by both file
   extension and magic bytes. Manifest paths cannot contain `..`,
   absolute paths, backslashes, NUL bytes, or symlinks.
4. **Zero-PII attestations and receipts.** Compliance Attestation Tokens
   reject any payload containing personal identity fields (`name`,
   `email`, `ssn`, `passport`, `address`, `ip_address`, and related
   keys). Receipts store only opaque salted commitments and issuer IDs.
5. **Loopback-only local console.** `hidingface ui` binds exclusively to
   loopback (`127.0.0.1`, `localhost`, or `::1`), loads zero external
   resources, and sets strict CSP, `X-Frame-Options: DENY`, and
   `X-Content-Type-Options: nosniff`.

## Honest Threat-Model Limits

- Network anonymity requires routing P2P traffic through an external
  anonymity layer such as Tor via `--proxy socks5h://127.0.0.1:9050`.
  Direct TCP connections expose your IP address to connected peers.
- Compliance Attestation Tokens hide your identity from model peers and
  hubs, while allowing a regulated Identity Attestation Provider to
  respond to lawful legal process if required by statute.
- No software license or repository layout can override a valid court
  order or platform terms of service. To protect availability, this
  repository stores zero model weights, zero user PII, and ships
  `scripts/mirror_repo.sh` for multi-forge mirroring and offline bundles.
