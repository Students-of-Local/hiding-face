<p align="center">
  <img src="assets/brand/primary.svg" width="128" height="128" alt="Hiding Face logo: obsidian-outlined gold oval face with a sly smirk hiding behind two diagonal hands with one peeking eye">
</p>

<h1 align="center">Hiding Face</h1>

<p align="center">
  <a href="https://github.com/Students-of-Local/hiding-face/actions/workflows/ci.yml"><img src="https://github.com/Students-of-Local/hiding-face/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-161B26.svg" alt="MIT License"></a>
  <a href="#support-hiding-face"><img src="https://img.shields.io/badge/donate-crypto-F5C542.svg" alt="Donate with crypto"></a>
</p>

Hiding Face is an independent, self-hosted Python protocol framework for peer-to-peer AI artifact verification, adaptive TRACE Act (H.R. 11301) policy enforcement, and direct crypto-paid peer inference. **This project publishes software only: we operate no central hub, host zero models, and collect zero user data.**

<p align="center">
  <img src="assets/brand/ui-screenshot.png" alt="Hiding Face local protocol workbench showing zero centrally hosted models, operator local manifests, active TRACE policy, and 402 quote tab">
</p>

## Why Hiding Face exists

On December 9, 2026, U.S. Reps. Josh Gottheimer (D-NJ) and John Moolenaar (R-MI) introduced the **TRACE Act (H.R. 11301)**, proposing KYC identity checks on centralized repository platforms for covered AI models.

Hiding Face gives developers and self-hosted operators a clean-room software framework that separates cryptographic verification and compliance checks from centralized hubs:

1. **Zero hosted models or PII:** This repository contains only MIT-licensed Python code, JSON policy templates, and original vector art. Operators run their own nodes on their own hardware with zero central servers or accounts.
2. **Direct P2P crypto-paid inference (`hidingface.inference`, `hidingface.payments`):** Any operator can expose a local inference backend (`llama-server`, Ollama, vLLM, Local Studio, or any custom `InferenceBackend`) over HTTP `402 Payment Required` with Ed25519-signed invoices, **EIP-681 payment URIs compatible with Rainbow Wallet, MetaMask, Rabby, and Coinbase Wallet**, pure-stdlib EVM JSON-RPC verification (ETH and USDC on Base, Ethereum, Arbitrum, Optimism, and Polygon), and replay protection.
3. **Zero-PII TRACE Act compliance (`hidingface.policy`, `hidingface.attestation`):** Uncovered local artifacts (`open` tier) run with zero account and zero token. Regulated artifacts (`covered` tier) fail closed unless accompanied by a short-lived Ed25519 **Compliance Attestation Token (CAT)** issued off-band by a trusted Identity Attestation Provider. Tokens reject all PII fields (`name`, `email`, `ssn`, `passport`, `address`, `ip_address`) and log only salted commitments to a hash-chained receipt ledger.
4. **Adaptive declarative rulepacks (`policy/*.json`):** Adapt immediately as legislation or Commerce rulemaking changes by swapping one JSON policy file (`trace-act-hr11301`, `strict-zero-trust`, `open-local-only`, or custom JSON).
5. **Streaming Merkle P2P and safe formats (`hidingface.store`, `hidingface.swarm`, `hidingface.security`):** Constant-memory streaming SHA-256 chunking and verification, multi-peer Peer Exchange (`/v1/peers`), automatic quarantine of peers returning corrupted chunks, TLS + Tor/SOCKS5h routing (`--proxy socks5h://127.0.0.1:9050`), and automatic blocking of `.pkl`, `.pt`, `.pth`, `.ckpt`, `.bin`, raw pickle headers, PyTorch ZIP pickle payloads, symlinks, and path traversal.

## Framework architecture

| Seam / Protocol | Purpose | Built-in implementations |
| --- | --- | --- |
| `InferenceBackend` | Execute local model inference | `OpenAICompatibleBackend` (llama-server, Ollama, vLLM), `EchoTestBackend` |
| `PaymentVerifier` | Verify P2P crypto settlement on HTTP 402 | `EvmJsonRpcVerifier` (native ETH + ERC-20 USDC), `SignedVoucherVerifier` |
| `AttestationProvider` | Issue zero-PII Ed25519 compliance tokens | `LocalEd25519IAP` (pluggable for external OIDC/eID/KYC IAPs) |
| `PolicyRulepack` | Classify `open` / `covered` / `blocked` artifacts | `trace-act-hr11301.json`, `strict-zero-trust.json`, `open-local-only.json` |
| `SwarmNode` / `SwarmClient` | Content-addressed Merkle P2P transport | Multi-peer striping, PEX, quarantine, TLS + RFC 1928 SOCKS5h/Tor client |

## Quick start

Requires Python 3.11 or newer.

```sh
pip install -e .
```

### 1. Index and serve your own local safe artifact

```sh
# Pack and sign a local safe file (.gguf, .safetensors, or .onnx) on your own machine
hidingface publish ./my-local-model.gguf \
  --id local/my-model-8b \
  --origin US \
  --params 8.0 \
  --sign

# Run a self-hosted peer node
hidingface serve --host 127.0.0.1 --port 7744 --policy trace-act-hr11301

# Pull and verify from a peer you trust (add --proxy socks5h://127.0.0.1:9050 for Tor)
hidingface pull local/my-model-8b --peer http://127.0.0.1:7744
```

### 2. Provide and pay for P2P inference with crypto (Rainbow Wallet / EVM)

```sh
# Provider: wrap a local llama-server/Ollama/vLLM server and accept USDC on Base (chain 8453)
hidingface provide \
  --backend openai \
  --upstream-url http://127.0.0.1:8080 \
  --payout-address 0xYourProviderAddressHere \
  --asset USDC \
  --chain-id 8453 \
  --price-per-1k 50000 \
  --rpc-url https://mainnet.base.org

# Requester: fetch a signed HTTP 402 quote containing an EIP-681 URI for Rainbow Wallet
hidingface quote local/my-model-8b --provider http://127.0.0.1:7755 --out invoice.json

# Pay the EIP-681 URI in Rainbow Wallet / MetaMask / Rabby, then submit the confirmed tx hash
hidingface infer local/my-model-8b \
  --provider http://127.0.0.1:7755 \
  --prompt "Explain content-addressed Merkle trees." \
  --invoice invoice.json \
  --tx-hash 0xYourConfirmedTxHash
```

### 3. Local protocol workbench

```sh
hidingface ui
```

## Python SDK

```python
import hidingface

manifest = hidingface.publish(
    source_path="./my-local-model.gguf",
    model_id="local/my-model-7b",
    origin_country="US",
    parameters_billions=7.0,
    signing_key=hidingface.KeyPair.generate(),
)

# Call a peer inference node with automatic HTTP 402 settlement callback
response = hidingface.infer(
    provider_url="http://127.0.0.1:7755",
    model_id="local/my-model-7b",
    prompt="Hello from a self-hosted peer.",
    payment_callback=lambda invoice: hidingface.create_signed_voucher_proof(invoice, payer_key),
)
print(response.text)
```

See runnable examples in [examples/p2p_paid_inference.py](examples/p2p_paid_inference.py) and [examples/custom_backend.py](examples/custom_backend.py).

## Documentation

- [Wire Protocol Specification (v1)](docs/PROTOCOL.md): Versioned HTTP routes, headers, Merkle math, EIP-681 invoices, and error codes for polyglot clients.
- [Architecture](docs/ARCHITECTURE.md): Merkle chunking, wire protocol, and zero-PII attestation flow.
- [P2P Inference & Crypto Payments](docs/INFERENCE.md): HTTP 402 settlement, EIP-681 Rainbow Wallet URIs, ETH/USDC JSON-RPC verification, and replay defense.
- [Compliance Model](docs/COMPLIANCE.md): Proposed TRACE Act (H.R. 11301) scope and adaptive JSON policy packs.
- [Legal, Constitutional, and Relay Notes](docs/LEGAL-AND-RELAYS.md): First, Fourth, and Fifth Amendment framing, debrid/caching relay boundaries, non-custodial FinCEN boundaries, and trademark independence.
- [Architecture Decision Records](docs/adr/): Recorded rationale for decoupled attestations, safe Merkle swarms, and non-custodial HTTP 402 settlement.
- [Decentralization](docs/DECENTRALIZATION.md): Peer Exchange (PEX), Tor/SOCKS5h routing, and multi-forge git mirroring via `scripts/mirror_repo.sh`.
- [Security Policy](SECURITY.md): Vulnerability reporting, defense boundaries, and threat-model limits.

## Support Hiding Face

Voluntary crypto donations to the address below are used **solely for the legal maintenance, compliance policy tracking, and open-source software upkeep of the Hiding Face framework**. Donations do not purchase hosted models, relay capacity, inference compute, or special access, and Hiding Face operates no hosted infrastructure.

Accepted on Ethereum and EVM-compatible networks (ETH, USDC, Base, Arbitrum, Optimism, Polygon; compatible with Rainbow Wallet, MetaMask, Rabby, and Coinbase Wallet):

```text
0x243eeB1ae280044bcAA675185f1907477dfFd6a5
```

- Verify on [Etherscan](https://etherscan.io/address/0x243eeB1ae280044bcAA675185f1907477dfFd6a5)
- Print from the CLI anytime with `hidingface donate`

## Legal and Trademark Notice

Hiding Face is an independent open-source software project maintained by Students of Local. It hosts zero AI models, stores zero personal data, and is **not affiliated with, endorsed by, or sponsored by Hugging Face, Inc., Rainbow, MetaMask, or any other third party**. All third-party product names mentioned in documentation (such as Ollama, vLLM, llama.cpp, Rainbow Wallet, and MetaMask) are trademarks of their respective owners and are referenced solely to describe technical interoperability. Nothing in this repository constitutes legal advice; operators are responsible for complying with applicable laws in their jurisdiction.

## License

MIT. See [LICENSE](LICENSE).
