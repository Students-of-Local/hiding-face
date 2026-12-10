<p align="center">
  <img src="assets/brand/primary.svg" width="128" height="128" alt="Hiding Face logo: smiling yellow face hiding behind two raised hands with one eye peeking through parted fingers">
</p>

<h1 align="center">Hiding Face</h1>

<p align="center">
  <a href="https://github.com/Students-of-Local/hiding-face/actions/workflows/ci.yml"><img src="https://github.com/Students-of-Local/hiding-face/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-111622.svg" alt="MIT License"></a>
  <a href="#support-hiding-face"><img src="https://img.shields.io/badge/donate-crypto-F08B00.svg" alt="Donate with crypto"></a>
</p>

Hiding Face is a decentralized, peer-to-peer AI model distribution framework built to comply with the proposed U.S. TRACE Act (H.R. 11301) while keeping real identities off model hubs and P2P peers.

<p align="center">
  <img src="assets/brand/ui-screenshot.png" alt="Hiding Face local web console showing stored verified models, active TRACE Act policy, and zero-PII receipt ledger">
</p>

## Why Hiding Face exists

On December 9, 2026, U.S. Reps. Josh Gottheimer (D-NJ) and John Moolenaar (R-MI) introduced the **TRACE Act (H.R. 11301)**, proposing banking-style "Know Your Customer" (KYC) identity verification for uploading or downloading covered AI models on centralized hubs such as Hugging Face and GitHub.

Centralizing government IDs on every model repository creates PII honeypots and risks sweeping small local models behind blanket identity walls. Hiding Face separates regulated identity checks from model hosting and weight transfer:

1. **Uncovered local models (`open` tier):** Community models below statutory capability thresholds and outside covered jurisdictions move over P2P with zero account, zero KYC token, and zero tracking.
2. **Covered models (`covered` tier):** Regulated uploads and downloads are gated fail-closed on the wire using short-lived Ed25519 **Compliance Attestation Tokens (CAT)** issued off-band by a trusted Identity Attestation Provider (IAP). Each token carries a fresh salted commitment and rejects any personal identity fields (`name`, `email`, `ssn`, `passport`, `address`, `ip_address`). Peers verify compliance offline without ever seeing who you are.
3. **Adaptive JSON policy packs:** Because H.R. 11301 is still in committee and Department of Commerce rulemaking has not been finalized, every threshold lives in versioned JSON rulepacks (`policy/trace-act-hr11301.json`, `policy/strict-zero-trust.json`, `policy/open-local-only.json`). Swap one file to adapt without touching code.
4. **Zero-trust P2P swarm:** Models are split into SHA-256 content-addressed chunks under a binary Merkle root. Multi-peer downloads verify every chunk on arrival, quarantine peers returning corrupted bytes, and recover automatically from honest peers. Route transfers through Tor or any SOCKS5h proxy with `--proxy socks5h://127.0.0.1:9050`.
5. **Safe weights by default:** Packing and verification scan both file extensions and magic bytes, blocking `.pkl`, `.pt`, `.pth`, `.ckpt`, `.bin`, raw Python pickle headers, and PyTorch ZIP archives containing `.pkl` entries.

## Quick start

Requires Python 3.11 or newer.

```sh
pip install -e .
```

Pack and sign a local safe model (`.gguf`, `.safetensors`, or `.onnx`):

```sh
hidingface publish ./llama-local-8b.gguf \
  --id community/llama-local-8b \
  --origin US \
  --params 8.0 \
  --sign
```

Start a decentralized P2P peer node:

```sh
hidingface serve --host 127.0.0.1 --port 7744 --policy trace-act-hr11301
```

Pull and verify the model from one or more peers (anonymous for `open` models; pass `--proxy socks5h://127.0.0.1:9050` for Tor routing):

```sh
hidingface pull community/llama-local-8b --peer http://127.0.0.1:7744
```

Run it directly with `llama.cpp` or any local runtime:

```sh
llama-cli -m "$(hidingface path community/llama-local-8b)/llama-local-8b.gguf"
```

Open the loopback-only local dashboard:

```sh
hidingface ui
```

## Covered models and zero-PII attestations

When a model meets a policy threshold (for example, `>= 100B` parameters or a covered origin under `policy/trace-act-hr11301.json`), peers enforce HTTP `403 COMPLIANCE_ATTESTATION_REQUIRED` unless the caller presents a valid Ed25519 CAT from a trusted IAP:

```sh
# Local dev/test IAP example (production uses an external regulated IAP)
hidingface attest mint-dev --subject-handle opaque-local-handle --out ./token.json
hidingface pull frontier/model-120b --peer http://127.0.0.1:7744 --attestation ./token.json

# Verify tamper-evident zero-PII hash-chained receipt ledger
hidingface receipts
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

report = hidingface.pull(
    ref=manifest.merkle_root,
    peers=["http://127.0.0.1:7744"],
)
print(report.output_dir, report.total_chunks)
```

## Documentation and resilience

- [Architecture](docs/ARCHITECTURE.md): Merkle chunking, wire protocol, and zero-PII attestation flow.
- [Compliance Model](docs/COMPLIANCE.md): Proposed TRACE Act (H.R. 11301) scope and adaptive JSON policy packs.
- [Decentralization](docs/DECENTRALIZATION.md): Peer Exchange (PEX), Tor/SOCKS5h routing, and multi-forge git mirroring via `scripts/mirror_repo.sh`.
- [Security Policy](SECURITY.md): Vulnerability reporting, defense boundaries, and honest threat-model limits.

This repository hosts only MIT-licensed code, policy templates, and original vector art. It stores zero model weights and zero personal data.

## Support Hiding Face

Hiding Face is free, MIT-licensed open-source software with no venture funding or paywalls. If you want to support ongoing development, you can donate via Ethereum or any EVM-compatible network (ETH, USDC, Base, Arbitrum, Optimism, Polygon):

```text
0x243eeB1ae280044bcAA675185f1907477dfFd6a5
```

- Verify on [Etherscan](https://etherscan.io/address/0x243eeB1ae280044bcAA675185f1907477dfFd6a5)
- Print from the CLI anytime with `hidingface donate`

## License

MIT. See [LICENSE](LICENSE).
