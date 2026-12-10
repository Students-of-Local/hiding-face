#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Memory-safe Rust core for Hiding Face Protocol v1.
//!
//! Enforces compile-time memory safety (`#![forbid(unsafe_code)]`, `#![deny(clippy::all)]`), fail-closed
//! compliance policy evaluation and lattice composition, zero-PII attestation
//! verification, crypto-agile hashing (SHA-256 through SHA3-512 / BLAKE2b),
//! classical Ed25519 + native NIST FIPS 204 ML-DSA-65 + hybrid post-quantum
//! signatures, and non-custodial EIP-681 payment URI generation.

pub mod attestation;
pub mod crypto;
pub mod payments;
pub mod policy;
pub mod security;
pub mod vcs;

pub const PROTOCOL_VERSION: &str = "1";
pub const SUPPORTED_SCHEMA_MAJOR: u32 = 1;
pub const DONATION_EVM_ADDRESS: &str = "0x243eeB1ae280044bcAA675185f1907477dfFd6a5";
