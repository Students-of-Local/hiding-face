<p align="center">
  <img src="assets/brand/primary.svg" width="128" height="128" alt="Isidore logo: circular liturgical navy seal featuring St. Isidore golden halo, vellum bishop miter with inlaid Latin cross, and open codex">
</p>

<h1 align="center">Isidore</h1>

<p align="center">
  <a href="https://github.com/Students-of-Local/isidore/actions/workflows/ci.yml"><img src="https://github.com/Students-of-Local/isidore/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-141C2E.svg" alt="MIT License"></a>
  <a href="#support-isidore"><img src="https://img.shields.io/badge/donate-crypto-EAB338.svg" alt="Donate with crypto"></a>
</p>

Isidore (`isid` / `isidore`), named after **St. Isidore of Seville** (Archbishop, author of the *Etymologiae*, and patron saint of the Internet, programmers, and open knowledge), is a standalone, self-hosted, post-quantum-ready open-source framework (Python SDK + memory-safe Rust core) for peer-to-peer AI artifact verification, adaptive multi-jurisdiction compliance policy enforcement, and direct crypto-paid peer inference. **This repository publishes software only: neither the authors nor Students of Local operate any central hub, seed node, tracker, relay, or inference server, host zero models, and collect zero user data. Anyone can install and run their own independent nodes or networks.**

<p align="center">
  <img src="assets/brand/ui-screenshot.png" alt="Isidore local protocol workbench showing St. Isidore branding, zero centrally hosted models, local manifests, active TRACE policy, and 402 quote tab">
</p>

## Why Isidore exists

On December 9, 2026, U.S. Reps. Josh Gottheimer (D-NJ) and John Moolenaar (R-MI) introduced the **TRACE Act (H.R. 11301)**, proposing KYC identity checks on centralized repository platforms for covered AI models. Similar compute-threshold regimes (such as **EU AI Act Art. 51 GPAI** at `10^25` FLOPs) are emerging globally.

Isidore gives developers and self-hosted operators a future-proof, clean-room software framework built for longevity, privacy, and lawful compliance:

1. **Zero hosted models or PII:** This repository contains only MIT-licensed Python and Rust source code, declarative JSON policy templates, cross-language conformance vectors, and original vector art. Operators run their own nodes on their own hardware with zero central servers, zero accounts, and zero telemetry.
2. **Post-quantum & crypto-agile by design (`isidore.crypto`, `rust/`):** Supports classical **Ed25519**, native **NIST FIPS 204 ML-DSA-65**, and **Hybrid `ed25519+ml-dsa-65`** signatures plus agile hashes (`sha256`, `sha3_256`, `blake2b`, `sha512`, `sha3_512`) across both Python (OpenSSL 3.5+) and our `#![forbid(unsafe_code)]` Rust core (`fips204` + `ed25519-dalek`), verified byte-for-byte via [spec/conformance_v1.json](spec/conformance_v1.json).
3. **Adaptive multi-jurisdiction policy lattice & revocations (`isidore.policy`, `isidore.attestation`):** Compose multiple laws at once with strictest-wins lattice rules (`isid policy compose trace-act-hr11301 eu-ai-act-gpai`), verify cryptographically signed policy updates, and enforce durable fail-closed `RevocationList` checks on tokens, IAP issuer keys, and publishers.
4. **Direct P2P crypto-paid inference (`isidore.inference`, `isidore.payments`):** Expose a local inference backend (`llama-server`, Ollama, vLLM, Local Studio, or any custom `InferenceBackend`) over HTTP `402 Payment Required` with signed invoices, **EIP-681 payment URIs compatible with Rainbow Wallet, MetaMask, Rabby, and Coinbase Wallet**, pure-stdlib EVM JSON-RPC verification (ETH and USDC on Base, Ethereum, Arbitrum, Optimism, and Polygon), and replay protection.
5. **Privacy-first P2P swarm, anti-leeching, & untraceable mask rotation (`isidore.store`, `isidore.swarm`, `isidore.reputation`, `isidore.sentinel`):** Constant-memory streaming chunking, randomized chunk fetch order, neutral `User-Agent: Isidore/1`, TLS 1.2+/1.3 + RFC 1928 SOCKS5h/Tor routing (`.onion` supported), cloud metadata SSRF blocking (including decimal/hex/IPv4-mapped IPv6), anti-leeching throttling with verified seeder priority, zero-PII pseudonymous seeder leaderboard with nullifier-guarded `change_mask()` rotation (wipes seeding history, preserves quantized secret trust score), and an ephemeral RAM-only `AntiSpySentinel` that bans surveillance crawlers, honeypot probes, and existence-oracle bots without blocking legitimate users.
6. **Train-and-publish, deep malware/spy-model screening, & amorphous continuous fuzzing (`isidore.training`, `isidore.scanner`, `isidore.amorphous`):** Publish freshly trained checkpoints and LoRA adapters directly with verifiable provenance (`isid train-publish`), deep container/polyglot/SSTI/ONNX-traversal scanning (`isid scan`), behavioral canary probing for covert exfiltration beacons, and a CSPRNG-seeded polymorphic adversarial test gate (`isid security-audit`) running continuously in CI.
7. **GitHub-independent decentralized VCS, compute mesh, Pi harness, & P-vs-NP ARSI (`isidore.vcs`, `isidore.compute`, `isidore.runtime`, `isidore.arsi`, `rust/src/vcs.rs`):** Built-in content-addressed VCS with M-of-N maintainer quorum governance, K-of-M decentralized CI attestations, and an unbypassable founder-proof AST/binary malware gate; bounded GPU/VRAM compute slice sharing for LoRA training, inference, and CI; a minimal Pi-style runtime harness running verified models/LoRAs directly inside the mesh; and P-vs-NP autonomous self-improvement backed by the **Courage** official text-only, prompt-injection-resistant model family (`courage-0.6b`, default `courage-1.7b`, `courage-4b`, `courage-8b`; specification in [policy/courage-family.json](policy/courage-family.json), zero weights hosted in repo) where unmodified quorum-approved agents patch vulnerabilities (red-first exploit proofs) and accelerate code (paired speedup proofs) with zero regressions.
8. **End-to-end Hybrid Post-Quantum Encryption & Autonomous Encrypted Swarm Formation (`isidore.e2ee`, `isidore.swarms`):** Encrypts all inference requests, responses, uploaded data files, messages, reasoning traces, and private training datasets with **X25519 + NIST FIPS 203 ML-KEM-768 + HKDF-SHA3-256 + AES-256-GCM** (`--encrypt`, `--require-e2ee`, `LocalEncryptedVault`), and lets peers and Courage agents form E2EE seed, inference, and agent swarms (`isid swarm-mesh create`) with forward-secret group-key rotation on leave or slash.

## Hybrid architecture (Python SDK + Rust core)

| Component / Seam | Purpose | Built-in implementations |
| --- | --- | --- |
| `rust/` (`isidore-core` + `isid` binary) | Zero-runtime memory-safe verification & policy CLI (`#![forbid(unsafe_code)]`) | `ed25519-dalek`, NIST FIPS 204 `fips204`, `sha2`/`sha3`/`blake2`, lattice policy composer |
| `InferenceBackend` | Execute local model inference in Python | `OpenAICompatibleBackend` (llama-server, Ollama, vLLM), `EchoTestBackend` |
| `PaymentVerifier` | Verify P2P crypto settlement on HTTP 402 | `EvmJsonRpcVerifier` (native ETH + ERC-20 USDC), `SignedVoucherVerifier` |
| `AttestationProvider` | Issue zero-PII Ed25519 / ML-DSA-65 compliance tokens | `LocalEd25519IAP` + `RevocationList` (pluggable for external OIDC/eID/KYC IAPs) |
| `PolicyRulepack` | Classify `open` / `covered` / `blocked` artifacts & compose laws | `trace-act-hr11301.json`, `eu-ai-act-gpai.json`, `strict-zero-trust.json`, `open-local-only.json` |
| `SwarmNode` / `SwarmClient` | Content-addressed Merkle P2P transport | Multi-peer striping, PEX, `/v1/capabilities`, quarantine, TLS + RFC 1928 SOCKS5h/Tor client |

## Quick start

### Python SDK & CLI (`isid` / `isidore`)

Requires Python 3.11 or newer. Installs both `isid` (short alias) and `isidore` for standalone use on your own machine or network:

```sh
# Install directly from GitHub
pip install git+https://github.com/Students-of-Local/isidore.git

# Or install from a local clone
git clone https://github.com/Students-of-Local/isidore.git
cd isidore
pip install -e .
```

### 1. Index and serve your own local safe artifact (classical or post-quantum hybrid)

```sh
# Pack and sign with Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 and SHA3-512
isid publish ./my-local-model.gguf \
  --id local/my-model-8b \
  --origin US \
  --params 8.0 \
  --hash-alg sha3_512 \
  --sig-alg ed25519+ml-dsa-65 \
  --sign

# Compose U.S. TRACE Act + EU AI Act GPAI policies simultaneously on one peer node
isid serve --host 127.0.0.1 --port 7744 \
  --policy trace-act-hr11301 \
  --policy eu-ai-act-gpai

# Pull and verify from a peer you trust (add --proxy socks5h://127.0.0.1:9050 for Tor)
isid pull local/my-model-8b --peer http://127.0.0.1:7744
```

### 2. Provide and pay for P2P inference with crypto (Rainbow Wallet / EVM)

```sh
# Provider: wrap a local llama-server/Ollama/vLLM server and accept USDC on Base (chain 8453)
isid provide \
  --backend openai \
  --upstream-url http://127.0.0.1:8080 \
  --payout-address 0xYourProviderAddressHere \
  --asset USDC \
  --chain-id 8453 \
  --price-per-1k 50000 \
  --rpc-url https://mainnet.base.org

# Requester: fetch a signed HTTP 402 quote containing an EIP-681 URI for Rainbow Wallet
isid quote local/my-model-8b --provider http://127.0.0.1:7755 --out invoice.json

# Pay the EIP-681 URI in Rainbow Wallet / MetaMask / Rabby, then submit the confirmed tx hash
isid infer local/my-model-8b \
  --provider http://127.0.0.1:7755 \
  --prompt "Explain content-addressed Merkle trees." \
  --invoice invoice.json \
  --tx-hash 0xYourConfirmedTxHash
```

### 3. Standalone Rust static `isid` binary (optional, zero Python runtime)

```sh
cargo build --release --manifest-path rust/Cargo.toml
./rust/target/release/isid capabilities
./rust/target/release/isid policy-compose policy/trace-act-hr11301.json policy/eu-ai-act-gpai.json
./rust/target/release/isid verify-manifest ./path/to/manifest.ism.json
```

### 4. Train-and-publish, mask rotation, anti-leech, and amorphous security audit

```sh
# Scan and publish a freshly trained checkpoint with provenance + Hybrid PQ signature
isid train-publish ./lora_checkpoint.safetensors \
  --id local/my-finetune-8b --origin US --params 8.0 \
  --steps 1200 --framework pytorch --hash-alg sha3_512 --sig-alg ed25519+ml-dsa-65 --sign

# Initialize a pseudonymous seeder mask, view leaderboard, and rotate via change-mask
isid mask init --pseudonym QuietCedar --sig-alg ed25519+ml-dsa-65
isid leaderboard
isid mask change --pseudonym SilverPine

# Run a peer node with anti-leeching + anti-spy sentinel active
isid serve --host 127.0.0.1 --port 7744 --anti-leech

# Run the amorphous polymorphic adversarial security audit (fresh mutations every run)
isid security-audit --iterations 40

# Offer a bounded 40% slice of local GPU compute for LoRA training, inference, and CI
isid compute offer --endpoint https://your-peer:7755 --gpu-percent 40 --payout-address 0xYourAddress

# Run a Merkle-verified model (+ optional LoRA) directly in the embedded Pi-style harness
isid pi run local/my-model-8b --prompt "Audit this parser." --backend echo

# Inspect GitHub-independent VCS quorum, Courage blueprint, and P-vs-NP ARSI task board
isid vcs status
isid arsi courage
isid arsi tasks

# Run Isidore's own ultrafast content-addressed decentralized CI locally or privately across P2P peers
isid ci run --iterations 15 --sign --sig-alg ed25519+ml-dsa-65
isid ci worker --host 127.0.0.1 --port 7766 --verifier-id peer-ci-1 --sig-alg ed25519+ml-dsa-65
isid ci mesh-verify --repo . --peer http://127.0.0.1:7766 --iterations 10

# Clone or sync the entire codebase directly from P2P peers (zero GitHub, optional Tor SOCKS5h)
isid vcs sync --peer http://127.0.0.1:7744 --proxy socks5h://127.0.0.1:9050

# Discover peers by role (models, ci_verify, vcs, swarm_relay, inference) via multi-hop signed gossip
isid gossip sync --peer http://127.0.0.1:7744 --max-hops 2
isid gossip discover --service ci_verify

# Control your device as an opportunistic cluster (pause seeding/inference/training anytime or schedule off-peak hours)
isid schedule set --seeding on --inference on --train on --hours 22-7 --ac-only on --gpu-percent 40
isid schedule pause
isid schedule resume

# Inspect auto-grouped standardized model/quant families vs untrusted custom-trained models
isid catalog show

# Generate Hybrid PQ KEM keys, encrypt uploaded files/datasets, and form an E2EE swarm
isid e2ee keygen
isid swarm-mesh create --name courage-security-swarm --kind agent_swarm
isid infer courage/courage-1.7b --provider http://127.0.0.1:7755 --prompt "Audit this module." --encrypt

# Drop-in integrations: OpenAI-compatible privacy gateway, verified model resolver, MCP stdio server, and Git hooks
isid gateway --port 8787 --provider http://127.0.0.1:7755   # Point OPENAI_BASE_URL=http://127.0.0.1:8787/v1 (E2EE on by default)
isid resolve local/my-model-7b --out ./verified_model       # Safe Merkle-verified replacement for snapshot_download
isid mcp                                                    # Zero-dependency MCP JSON-RPC 2.0 stdio server for AI agents/IDEs
isid hooks install --hook pre-push                          # Automatic local decentralized CI gate on git push
```

### 5. Local protocol workbench

```sh
isid ui
```

## Python SDK

```python
import isidore

kp = isidore.KeyPair.generate(sig_alg="ed25519+ml-dsa-65")
manifest = isidore.publish(
    source_path="./my-local-model.gguf",
    model_id="local/my-model-7b",
    origin_country="US",
    parameters_billions=7.0,
    signing_key=kp,
)

# Call a peer inference node with automatic HTTP 402 settlement callback
response = isidore.infer(
    provider_url="http://127.0.0.1:7755",
    model_id="local/my-model-7b",
    prompt="Hello from a self-hosted peer.",
    payment_callback=lambda invoice: isidore.create_signed_voucher_proof(invoice, payer_key),
)
print(response.text)
```

See runnable examples in [examples/p2p_paid_inference.py](examples/p2p_paid_inference.py) and [examples/custom_backend.py](examples/custom_backend.py).

## Documentation

- [Wire Protocol Specification (v1)](docs/PROTOCOL.md): Versioned HTTP routes, `/v1/capabilities`, post-quantum `ml-dsa-65` and hybrid `ed25519+ml-dsa-65` encoding, Merkle math, EIP-681 invoices, and error codes.
- [Legal, Constitutional, Caselaw, and Relay Notes](docs/LEGAL-AND-RELAYS.md): Verified U.S. caselaw engineering table (*Van Loon*, *Loper Bright*, *West Virginia v. EPA*, *FCC v. Fox*, *Sony*, *Grokster*, *Junger*, *Corley*, *McIntyre*, *Carpenter*, *Jack Daniel's*, *New Kids*), pending/international laws, post-quantum privacy model, debrid boundaries, and FinCEN context.
- [The Courage Charter](docs/COURAGE-CHARTER.md): Western and Christian human-dignity philosophical grounding, prompt-injection resistance, exact-model Merkle spot audits, and monotonic P-vs-NP ARSI invariants for the multi-size Courage model family (`0.6B`, `1.7B`, `4B`, `8B`).
- [Architecture Decision Records](docs/adr/): Recorded rationale for decoupled attestations (ADR-0001), safe Merkle swarms (ADR-0002), non-custodial HTTP 402 settlement (ADR-0003), post-quantum crypto-agility + Rust core (ADR-0004), and decentralized VCS + compute mesh + P-vs-NP ARSI (ADR-0005).
- [Architecture](docs/ARCHITECTURE.md): Merkle chunking, wire protocol, and zero-PII attestation flow.
- [P2P Inference & Crypto Payments](docs/INFERENCE.md): HTTP 402 settlement, EIP-681 Rainbow Wallet URIs, ETH/USDC JSON-RPC verification, and replay defense.
- [Compliance Model](docs/COMPLIANCE.md): Proposed TRACE Act (H.R. 11301) scope, EU AI Act GPAI composition, and adaptive JSON policy packs.
- [Decentralization](docs/DECENTRALIZATION.md): Peer Exchange (PEX), Tor/SOCKS5h routing, and multi-forge git mirroring via `scripts/mirror_repo.sh`.
- [Security Policy](SECURITY.md): Vulnerability reporting, defense boundaries, and threat-model limits.

## Support Isidore

Voluntary crypto donations to the address below are used **solely for the legal maintenance, compliance policy tracking, and open-source software upkeep of the Isidore framework**. Donations do not purchase hosted models, relay capacity, inference compute, or special access, and Isidore operates no hosted infrastructure.

Accepted on Ethereum and EVM-compatible networks (ETH, USDC, Base, Arbitrum, Optimism, Polygon; compatible with Rainbow Wallet, MetaMask, Rabby, and Coinbase Wallet):

```text
0x243eeB1ae280044bcAA675185f1907477dfFd6a5
```

- Verify on [Etherscan](https://etherscan.io/address/0x243eeB1ae280044bcAA675185f1907477dfFd6a5)
- Print from the CLI anytime with `isid donate` (or `isidore donate`)

## Legal and Trademark Notice

Isidore is an independent open-source software framework published by Students of Local under the MIT License. Neither the authors nor Students of Local operate hosted nodes, relays, trackers, or inference endpoints, host zero AI models, and store zero personal data. Isidore is **not affiliated with, endorsed by, or sponsored by any third-party AI platform or wallet provider**. All third-party product names mentioned in documentation (such as Ollama, vLLM, llama.cpp, Rainbow Wallet, and MetaMask) are trademarks of their respective owners and are referenced solely to describe technical interoperability. Nothing in this repository constitutes legal advice; operators are responsible for complying with applicable laws in their jurisdiction.

## License

MIT. See [LICENSE](LICENSE).
