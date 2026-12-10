# ADR-0001: Decoupled Zero-PII Compliance Attestations

- **Status:** Accepted
- **Date:** 2026-12-10

## Context

The proposed TRACE Act (H.R. 11301) seeks identity verification for
uploading or downloading covered AI models on centralized repositories.
Storing real names, government IDs, and download histories directly on
model hubs creates high-value PII honeypots and risks sweeping uncovered
local models behind blanket ID gates.

## Decision

Separate identity verification from model distribution and peer
inference using short-lived Ed25519 `ComplianceAttestationToken` (CAT)
objects issued off-band by regulated Identity Attestation Providers
(IAPs). Enforce schema-level rejection of all PII keys (`name`, `email`,
`ssn`, `passport`, `address`, `ip_address`) and store only unlinkable
salted `subject_commitment` hashes in tamper-evident hash-chained
receipts. Uncovered `open` artifacts require zero token and zero receipt.

## Consequences

- Peers and indexers never handle personal data and verify tokens offline
  in microseconds.
- Operators adapt to changing rulemaking by swapping a single declarative
  JSON policy file (`policy/*.json`) without code changes.
