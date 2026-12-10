# Peer-to-Peer Crypto-Paid Inference

Hiding Face lets peers serve local model inference directly to each other and settle payments peer-to-peer in ETH or USDC with no central broker, no accounts, and zero PII on the wire.

## Protocol Flow (HTTP 402 + EIP-681)

1. **Discover and quote:** A caller queries `GET /v1/inference/models` or `POST /v1/inference/quote` on a provider peer.
2. **Signed invoice:** If the provider charges for compute, it returns an Ed25519-signed `InferenceInvoice` containing:
   - `recipient_address` (provider's own EVM `0x...` address)
   - `asset` (`ETH` or `USDC`) and `chain_id` (`8453` Base, `1` Ethereum, `42161` Arbitrum, `10` Optimism, `137` Polygon)
   - `amount_atomic` (wei for ETH, 6-decimal micro-units for USDC)
   - `eip681_uri`: Standard EIP-681 payment URI ready for **Rainbow Wallet**, MetaMask, Coinbase Wallet, Rabby, or any EVM wallet:
     - ETH: `ethereum:<recipient>@<chain_id>?value=<amount_wei>`
     - USDC: `ethereum:<usdc_contract>@<chain_id>/transfer?address=<recipient>&uint256=<amount_atomic>`
3. **Direct wallet settlement:** The caller pays the provider's address directly from their wallet (for example Rainbow Wallet) or signs an off-chain Ed25519 channel voucher, then retries `POST /v1/inference/completions` with `X-HidingFace-Payment-Proof`.
4. **Fail-closed verification and replay defense:**
   - `EvmJsonRpcVerifier` verifies the transaction on-chain via standard JSON-RPC (`eth_getTransactionReceipt`, `eth_getTransactionByHash`, `eth_blockNumber`), checking `status == 0x1`, confirmation depth, recipient address, ERC-20 `Transfer` logs for USDC, and exact amount.
   - `SpentPaymentStore` records every redeemed `tx_hash` and `voucher_id` in an append-only ledger so no payment can ever be replayed.
5. **TRACE compliance integration:** If a hosted model is classified as `covered` under the active JSON policy pack, the provider enforces `403 COMPLIANCE_ATTESTATION_REQUIRED` before accepting payment or running inference.

## Running a Paid Provider Node

Start a local inference server (such as `llama-server`, Ollama, or vLLM on `http://127.0.0.1:8080`), then expose it over Hiding Face:

```sh
hidingface provide \
  --backend openai \
  --upstream-url http://127.0.0.1:8080 \
  --payout-address 0xYourProviderAddressHere \
  --asset USDC \
  --chain-id 8453 \
  --price-per-1k 50000 \
  --min-price 10000 \
  --rpc-url https://mainnet.base.org
```

## Calling a Paid Provider Peer

```sh
# 1. Fetch a signed quote and EIP-681 URI (works directly with Rainbow Wallet)
hidingface quote local/my-model-7b --provider http://127.0.0.1:7755 --out invoice.json

# 2. Pay the EIP-681 URI in Rainbow Wallet (or any EVM wallet) and pass the tx hash
hidingface infer local/my-model-7b \
  --provider http://127.0.0.1:7755 \
  --prompt "Summarize Merkle verification." \
  --invoice invoice.json \
  --tx-hash 0xYourConfirmedTransactionHash
```

Route client calls through Tor with `--proxy socks5h://127.0.0.1:9050` so providers never learn your IP address.
