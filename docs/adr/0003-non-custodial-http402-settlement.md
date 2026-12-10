# ADR-0003: Non-Custodial HTTP 402 + EIP-681 Peer Settlement

- **Status:** Accepted
- **Date:** 2026-12-10

## Context

Peers serving GPU inference to other peers need a permissionless way to
settle micropayments without routing funds through a central custodian,
escrow, or account system.

## Decision

Implement HTTP `402 Payment Required` with Ed25519-signed quotes
(`InferenceInvoice`) carrying standard **EIP-681 `ethereum:` URIs**
(supported natively by Rainbow Wallet, MetaMask, Rabby, and Coinbase
Wallet). Support two pluggable `PaymentVerifier` backends: pure-stdlib
`EvmJsonRpcVerifier` (native ETH and ERC-20 USDC `Transfer` logs with
confirmation depth checks) and offline `SignedVoucherVerifier` for P2P
payment channels. Guard against replay and concurrent double-spend races
using an in-flight lock plus durable `SpentPaymentStore`.

## Consequences

- Hiding Face takes zero custody and zero protocol fees, staying purely
  non-custodial open-source software.
- Voluntary donations to `0x243eeB1ae280044bcAA675185f1907477dfFd6a5`
  remain strictly separated and designated solely for legal maintenance
  and open-source upkeep of the framework.
