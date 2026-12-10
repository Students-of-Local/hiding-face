<p align="center">
  <img src="assets/brand/primary.svg" width="128" height="128" alt="Hiding Face logo: obsidian-outlined gold face with a sly smirk hiding behind two diagonal hands with one peeking eye">
</p>

<h1 align="center">Hiding Face</h1>

<p align="center">
  <a href="https://github.com/Students-of-Local/hiding-face/actions/workflows/ci.yml"><img src="https://github.com/Students-of-Local/hiding-face/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-161B26.svg" alt="MIT License"></a>
  <a href="#support-hiding-face"><img src="https://img.shields.io/badge/donate-crypto-F5C542.svg" alt="Donate with crypto"></a>
</p>

Hiding Face is an extensible, decentralized Python framework for peer-to-peer AI model distribution and direct crypto-paid peer inference, built to adapt to the proposed U.S. TRACE Act (H.R. 11301) while keeping personal identity off peers, hubs, and indexes.

<p align="center">
  <img src="assets/brand/ui-screenshot.png" alt="Hiding Face local web console showing stored verified models, active TRACE Act policy, and zero-PII receipt ledger">
</p>

## Why Hiding Face exists

On December 9, 2026, U.S. Reps. Josh Gottheimer (D-NJ) and John Moolenaar (R-MI) introduced the **TRACE Act (H.R. 11301)**, proposing banking-style KYC identity verification for users uploading or downloading covered AI models on centralized hubs such as Hugging Face and GitHub.

This repository hosts **zero model weights and zero user data**. It is pure MIT-licensed software designed around five extensible framework seams:

1. **Zero-trust P2P weight swarm (`hidingface.swarm`, `hidingface.store`):** Models are split into SHA-256 content-addressed chunks under a binary Merkle root. Multi-peer downloads verify every chunk on arrival, quarantine peers returning poisoned bytes, discover peers via Peer Exchange (`/v1/peers`), and support Tor/SOCKS5h routing (`--proxy socks5h://127.0.0.1:9050`).
2. **Direct P2P crypto-paid inference (`hidingface.inference`, `hidingface.payments`):** Any node can serve local inference (`llama-server`, Ollama, vLLM, Local Studio, or any custom `InferenceBackend`) to other peers and settle directly peer-to-peer in **ETH or USDC** (Ethereum, Base, Arbitrum, Optimism, Polygon) over HTTP `402 Payment Required` with Ed25519-signed invoices, **EIP-681 payment URIs compatible with Rainbow Wallet, MetaMask, Rabby, and Coinbase Wallet**, on-chain JSON-RPC verification, and replay protection.
3. **Zero-PII TRACE Act compliance (`hidingface.policy`, `hidingface.attestation`):** Uncovered local models (`open` tier) move anonymously with zero account and zero token. Regulated models (`covered` tier) fail closed unless accompanied by a short-lived Ed25519 **Compliance Attestation Token (CAT)** issued off-band by a trusted Identity Attestation Provider. Tokens reject all PII fields (`name`, `email`, `ssn`, `passport`, `address`, `ip_address`) and log only salted commitments to a hash-chained receipt ledger.
4. **Adaptive declarative policy packs (`policy/*.json`):** Update statutory thresholds as rulemaking changes by swapping a single JSON file (`trace-act-hr11301`, `strict-zero-trust`, `open-local-only`, or custom JSON).
5. **Safe weights by default (`hidingface.security`):** Packing and verification inspect both extensions and magic bytes, blocking `.pkl`, `.pt`, `.pth`, `.ckpt`, `.bin`, raw Python pickle headers, PyTorch ZIP pickle payloads, symlinks, and path traversal.

## Framework architecture

| Seam / Protocol | Purpose | Built-in implementations |
| --- | --- | --- |
| `InferenceBackend` | Execute local model inference | `OpenAICompatibleBackend` (llama.cpp, Ollama, vLLM), `EchoTestBackend` |
| `PaymentVerifier` | Verify P2P crypto settlement on HTTP 402 | `EvmJsonRpcVerifier` (native ETH + ERC-20 USDC), `SignedVoucherVerifier` |
| `AttestationProvider` | Issue zero-PII Ed25519 compliance tokens | `LocalEd25519IAP` (pluggable for external OIDC/eID/KYC IAPs) |
| `PolicyRulepack` | Classify `open` / `covered` / `blocked` models | `trace-act-hr11301.json`, `strict-zero-trust.json`, `open-local-only.json` |
| `SwarmNode` / `SwarmClient` | Content-addressed Merkle P2P weight swarm | Multi-peer striping, PEX, quarantine, RFC 1928 SOCKS5h/Tor client |

## Quick start

Requires Python 3.11 or newer.

```sh
pip install -e .
```

### 1. Distribute and pull models over P2P

```sh
# Pack and sign a safe local weight file (.gguf, .safetensors, or .onnx)
hidingface publish ./llama-local-8b.gguf \
  --id community/llama-local-8b \
  --origin US \
  --params 8.0 \
  --sign

# Serve chunks over P2P
hidingface serve --host 127.0.0.1 --port 7744 --policy trace-act-hr11301

# Pull and verify from peers (add --proxy socks5h://127.0.0.1:9050 for Tor)
hidingface pull community/llama-local-8b --peer http://127.0.0.1:7744

# Run locally with llama.cpp
llama-cli -m "$(hidingface path community/llama-local-8b)/llama-local-8b.gguf"
```

### 2. Provide and pay for P2P inference with crypto (Rainbow Wallet / EVM)

```sh
# Provider: serve local llama-server/Ollama/vLLM and accept USDC on Base (chain 8453)
hidingface provide \
  --backend openai \
  --upstream-url http://127.0.0.1:8080 \
  --payout-address 0xYourProviderAddressHere \
  --asset USDC \
  --chain-id 8453 \
  --price-per-1k 50000 \
  --rpc-url https://mainnet.base.org

# Requester: get a signed HTTP 402 quote containing an EIP-681 URI for Rainbow Wallet
hidingface quote community/llama-local-8b --provider http://127.0.0.1:7755 --out invoice.json

# Pay the EIP-681 URI in Rainbow Wallet / MetaMask / Rabby, then submit the tx hash
hidingface infer community/llama-local-8b \
  --provider http://127.0.0.1:7755 \
  --prompt "Explain content-addressed Merkle trees." \
  --invoice invoice.json \
  --tx-hash 0xYourConfirmedTxHash
```

### 3. Local web console

```sh
hidingface ui
```

## Python SDK

```python
import hidingface

manifest = hidingface.publish(
    source_path="./model.gguf",
    model_id="community/demo-7b",
    origin_country="US",
    parameters_billions=7.0,
    signing_key=hidingface.KeyPair.generate(),
)

# Pull weights from peers
report = hidingface.pull(ref=manifest.merkle_root, peers=["http://127.0.0.1:7744"])

# Call a peer inference node with automatic HTTP 402 settlement callback
response = hidingface.infer(
    provider_url="http://127.0.0.1:7755",
    model_id="community/demo-7b",
    prompt="Hello from a private peer.",
    payment_callback=lambda invoice: hidingface.create_signed_voucher_proof(invoice, payer_key),
)
print(response.text)
```

See runnable examples in [examples/p2p_paid_inference.py](examples/p2p_paid_inference.py) and [examples/custom_backend.py](examples/custom_backend.py).

## Documentation

- [Architecture](docs/ARCHITECTURE.md): Merkle chunking, wire protocol, and zero-PII attestation flow.
- [P2P Inference & Crypto Payments](docs/INFERENCE.md): HTTP 402 settlement, EIP-681 Rainbow Wallet URIs, ETH/USDC JSON-RPC verification, and replay defense.
- [Compliance Model](docs/COMPLIANCE.md): Proposed TRACE Act (H.R. 11301) scope and adaptive JSON policy packs.
- [Decentralization](docs/DECENTRALIZATION.md): Peer Exchange (PEX), Tor/SOCKS5h routing, and multi-forge git mirroring via `scripts/mirror_repo.sh`.
- [Security Policy](SECURITY.md): Vulnerability reporting, defense boundaries, and threat-model limits.

## Support Hiding Face

Hiding Face is free, MIT-licensed open-source software with no venture funding or paywalls. Support development via Ethereum or any EVM network (ETH, USDC, Base, Arbitrum, Optimism, Polygon; compatible with Rainbow Wallet, MetaMask, Rabby, and Coinbase Wallet):

```text
0x243eeB1ae280044bcAA675185f1907477dfFd6a5
```

- Verify on [Etherscan](https://etherscan.io/address/0x243eeB1ae280044bcAA675185f1907477dfFd6a5)
- Print from the CLI anytime with `hidingface donate`

## License

MIT. See [LICENSE](LICENSE).
