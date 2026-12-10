# Legal Compliance Model (TRACE Act, H.R. 11301)

*This document explains the technical compliance architecture of Hiding
Face. It is not legal advice; consult qualified counsel for your
jurisdiction and deployment. Hiding Face is an independent open-source
software framework by Students of Local; it hosts zero models, operates
zero centralized hubs, and is not affiliated with or endorsed by Hugging
Face, Inc. or any third party.*

## Legislative Context

On December 9, 2026, U.S. Representatives Josh Gottheimer (D-NJ) and
John Moolenaar (R-MI) introduced the **TRACE Act (H.R. 11301)**. As
introduced, the bill directs the U.S. Department of Commerce to require
identity verification ("Know Your Customer") for users uploading or
downloading covered AI models, autonomous agents, or cyber tools on
repository platforms, focusing on:

1. Models and tools developed in or tied to designated countries of
   concern.
2. Frontier models crossing capability or scale thresholds established by
   the Department of Commerce.

Because H.R. 11301 is in legislative committee and Commerce rulemaking
does not yet exist, thresholds and exemptions may change.

## How Hiding Face Complies While Protecting Privacy

Hiding Face is built to **comply** with statutory gating on covered
models rather than evade it, while eliminating centralized PII honeypots
and keeping uncovered local models frictionless:

| Model class | Centralized hub KYC | Hiding Face |
| --- | --- | --- |
| Uncovered local models (`open`) | Often swept into site-wide ID gates | Anonymous P2P download; zero account, zero token, zero tracking |
| Regulated models (`covered`) | Real name and ID stored on every hub | Short-lived Ed25519 Compliance Attestation Token; zero PII on peers or indexes |
| Unsafe weight files (`.pkl`, `.pt`) | Frequently downloadable as raw blobs | Blocked by default via extension and magic-byte inspection |

### Adapting to Future Rulemaking

Operators update compliance rules by swapping one JSON policy file
instead of modifying software:

- `policy/trace-act-hr11301.json`: Baseline matching the introduced
  H.R. 11301 scope (covered origins, offensive cyber categories, and
  configurable frontier parameter/compute thresholds; fail-closed on
  missing metadata).
- `policy/strict-zero-trust.json`: Organization profile requiring
  `kyc_l2` attestation above 1B parameters.
- `policy/open-local-only.json`: Refuses all covered models locally so a
  community node handles only uncovered open-weight models and never
  needs attestation keys.

Pass `--policy /path/to/custom-rulepack.json` to any CLI command or
`SwarmNode` to apply updated statutory thresholds immediately.
