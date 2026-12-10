# Legal, Constitutional, and Relay Architecture Notes

*This document summarizes the constitutional principles, statutory
boundaries, and relay/debrid trade-offs that informed Hiding Face's
technical design. It is general informational commentary, not legal
advice. Consult qualified counsel for your jurisdiction and deployment.*

## 1. Constitutional Principles Behind Privacy-Preserving Software

Hiding Face is built as clean-room, MIT-licensed, general-purpose
software that hosts zero models and collects zero personal data. Four
well-established U.S. constitutional principles explain why separating
software protocols from centralized identity honeypots matters:

### First Amendment: Source Code as Speech and Anonymous Association

- **Code as protected expression:** Federal courts of appeals have
  recognized that computer source code is protected expression under the
  First Amendment, including *Bernstein v. U.S. Department of Justice*,
  176 F.3d 1132 (9th Cir. 1999), *Junger v. Daley*, 209 F.3d 481 (6th
  Cir. 2000), and *Universal City Studios, Inc. v. Corley*, 273 F.3d 429
  (2d Cir. 2001). Publishing neutral cryptographic verification,
  peer-to-peer transport, and policy-evaluation software without hosting
  regulated weights or circumvention tools remains squarely within
  protected software publication.
- **Anonymous speech and registration burdens:** The U.S. Supreme Court
  has consistently recognized that mandatory real-name registration for
  ordinary speech chills protected expression (*McIntyre v. Ohio
  Elections Commission*, 514 U.S. 334 (1995); *NAACP v. Alabama*, 357
  U.S. 449 (1958); *Watchtower Bible & Tract Society of New York, Inc.
  v. Village of Stratton*, 536 U.S. 150 (2002)).
- **Least-restrictive technical alternative:** Where Congress or an
  agency asserts a national security interest over specific frontier or
  foreign-adversary cyber tools, restrictions on speech-adjacent tools
  still face tailoring scrutiny. Hiding Face's blinded Ed25519
  Compliance Attestation Token demonstrates that statutory gating on
  covered models does not require centralized identity dossiers on model
  hubs or blanket ID checks on uncovered local models.

### Fourth Amendment: Avoiding Centralized PII Honeypots

- Under the traditional Third-Party Doctrine (*Smith v. Maryland*, 442
  U.S. 735 (1979); *United States v. Miller*, 425 U.S. 435 (1976)),
  personal identity and activity logs held by centralized commercial
  platforms have historically received weaker Fourth Amendment
  protection, even after the Supreme Court's limits on pervasive digital
  tracking in *Carpenter v. United States*, 585 U.S. 296 (2018).
- By storing zero names, zero emails, zero government IDs, and zero
  IP-to-identity tables on peer nodes and indexers, Hiding Face
  eliminates the centralized PII honeypot by architecture.

### Fifth Amendment Due Process: Clear, Auditable Rules

- Civil penalties tied to shifting technical thresholds (such as future
  Department of Commerce capability rules under the proposed TRACE Act,
  H.R. 11301) create fair-notice risk for developers and operators.
- Hiding Face externalizes every classification threshold into
  versioned, human-readable JSON rulepacks (`policy/*.json`) with
  fail-closed defaults so operators know exactly what a node allows or
  blocks before running it.

## 2. Debrid Services and Caching Relays

Debrid services and high-bandwidth caching relays fetch peer-to-peer
content on behalf of end users, cache chunks, and serve them back over
standard HTTPS.

### Why Merkle Content Addressing Works With Relays

Because Hiding Face identifies every artifact by its domain-separated
SHA-256 Merkle root and verifies every chunk on arrival:

- Clients do not need to trust a caching relay or CDN mirror for
  integrity. A single flipped bit fails SHA-256 verification and
  triggers automatic peer quarantine.
- Clients behind strict NAT or mobile networks can pull chunks over
  plain HTTPS (`https://` TLS is supported directly and over SOCKS5h/Tor)
  from any self-hosted caching mirror or compatible relay.

### Legal Risk Boundaries for Relay and Debrid Operators

Real-world enforcement actions against centralized debrid providers show
where legal liability arises: operating a centralized commercial cache
that knowingly stores and monetizes copyrighted or restricted third-party
files strips away passive-conduit safe harbors.

Hiding Face enforces three structural boundaries:

1. **Students of Local operates zero hosted debrid or relay servers.**
   This repository ships protocol code only.
2. **Operators choose their own compliance profile.** A community mirror
   or self-hosted relay that wants zero attestation obligations runs with
   `--policy open-local-only`, refusing all covered artifacts outright.
   An operator that serves covered artifacts enforces fail-closed
   `X-HidingFace-Attestation` verification on every chunk.
3. **Never use relays to evade lawful duties.** Technical privacy layers
   (Tor, SOCKS5h, TLS relays) protect users against passive surveillance
   and peer IP exposure; they do not exempt an operator from applicable
   copyright, export-control, or statutory obligations in their
   jurisdiction.

## 3. Non-Custodial Crypto Settlement (FinCEN Context)

Hiding Face's HTTP 402 inference protocol is strictly non-custodial:

- The software never holds user funds, never pools deposits, never
  operates an escrow or relay treasury, and takes zero protocol fees.
- Payments settle directly from the requester's self-custodied wallet
  (such as Rainbow Wallet, MetaMask, Rabby, or Coinbase Wallet via
  EIP-681 URIs) to the provider's own EVM address, verified directly
  against an operator-chosen JSON-RPC endpoint.
- Under FinCEN's 2019 Convertible Virtual Currency Guidance
  (`FIN-2019-G001`), publishing non-custodial software and unhosted
  wallet tooling is distinct from acting as a money transmitter.
  Individual providers earning revenue from inference remain responsible
  for their own tax reporting, sanctions (OFAC) screening, and local
  regulatory compliance.
- Voluntary donations sent to `0x243eeB1ae280044bcAA675185f1907477dfFd6a5`
  are strictly for legal maintenance, compliance research, and
  open-source upkeep of the Hiding Face framework. They do not buy
  hosted models, relay services, or inference compute.

## 4. Trademark and Trade-Dress Independence

- Hiding Face is an independent open-source project by Students of Local
  and is not affiliated with, endorsed by, or sponsored by Hugging Face,
  Inc., Rainbow, MetaMask, or any other third party.
- All brand assets are generated programmatically from clean-room
  geometric code (`scripts/build_brand.py`) using a distinct obsidian-and-gold
  oval mark, distinct CLI binary (`hidingface`), distinct wire headers
  (`X-HidingFace-*`), and a distinct local workbench UI.
- Neither the repository nor its screenshots host or promote third-party
  proprietary model weights.
