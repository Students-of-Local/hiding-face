#![forbid(unsafe_code)]

//! Audited crypto-agile primitives matching Python `hidingface.crypto` byte-for-byte.
//!
//! Supports:
//! - Hashes: `sha256`, `sha512`, `sha3_256`, `sha3_512`, `blake2b` (256-bit)
//! - Signatures: `ed25519`, NIST FIPS 204 `ml-dsa-65`, and hybrid `ed25519+ml-dsa-65`
//! - Domain-separated binary Merkle trees and salted unlinkable subject commitments

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use blake2::digest::consts::U32;
use blake2::Blake2b;
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqSigner, Verifier as PqVerifier};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use sha3::{Sha3_256, Sha3_512};
use std::collections::BTreeMap;
use thiserror::Error;

pub const DEFAULT_HASH_ALG: &str = "sha256";
pub const DEFAULT_SIG_ALG: &str = "ed25519";
pub const PQ_SIG_ALG: &str = "ml-dsa-65";
pub const HYBRID_PQ_SIG_ALG: &str = "ed25519+ml-dsa-65";

const ED25519_PRIV_LEN: usize = 32;
const ED25519_PUB_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Unsupported hash algorithm '{0}'")]
    UnsupportedHash(String),
    #[error("Unsupported signature algorithm '{0}'")]
    UnsupportedSignature(String),
    #[error("Invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("Invalid key or signature material: {0}")]
    InvalidMaterial(String),
}

pub fn supported_hash_algorithms() -> &'static [&'static str] {
    &["blake2b", "sha256", "sha3_256", "sha3_512", "sha512"]
}

pub fn supported_signature_algorithms() -> &'static [&'static str] {
    &["ed25519", "ed25519+ml-dsa-65", "ml-dsa-65"]
}

/// Deterministic ASCII-escaped, key-sorted, zero-whitespace JSON matching
/// Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out.into_bytes()
}

fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_ascii_json_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_ascii_json_string(k, out);
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
    }
}

fn write_ascii_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
        }
    }
    out.push('"');
}

pub fn hash_hex(data: &[u8], hash_alg: &str) -> Result<String, CryptoError> {
    match hash_alg.trim().to_ascii_lowercase().as_str() {
        "sha256" => Ok(hex::encode(Sha256::digest(data))),
        "sha512" => Ok(hex::encode(Sha512::digest(data))),
        "sha3_256" => Ok(hex::encode(Sha3_256::digest(data))),
        "sha3_512" => Ok(hex::encode(Sha3_512::digest(data))),
        "blake2b" => {
            type Blake2b256 = Blake2b<U32>;
            Ok(hex::encode(Blake2b256::digest(data)))
        }
        other => Err(CryptoError::UnsupportedHash(other.to_string())),
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Domain-separated binary Merkle root matching Python `compute_merkle_root`.
pub fn compute_merkle_root(leaf_hashes: &[String], hash_alg: &str) -> Result<String, CryptoError> {
    if leaf_hashes.is_empty() {
        return hash_hex(b"hidingface:merkle:empty", hash_alg);
    }
    let mut level: Vec<String> = Vec::with_capacity(leaf_hashes.len());
    for h in leaf_hashes {
        let raw = hex::decode(h).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
        let mut buf = Vec::with_capacity(1 + raw.len());
        buf.push(0x00);
        buf.extend_from_slice(&raw);
        level.push(hash_hex(&buf, hash_alg)?);
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = hex::decode(&pair[0]).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
            let right_hex = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            let right = hex::decode(right_hex).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
            let mut buf = Vec::with_capacity(1 + left.len() + right.len());
            buf.push(0x01);
            buf.extend_from_slice(&left);
            buf.extend_from_slice(&right);
            next.push(hash_hex(&buf, hash_alg)?);
        }
        level = next;
    }
    Ok(level.remove(0))
}

/// Unlinkable salted subject commitment matching Python `create_blinded_commitment`.
pub fn create_blinded_commitment(
    subject_secret: &str,
    nonce: Option<&[u8]>,
    hash_alg: &str,
) -> Result<(String, String), CryptoError> {
    let salt: Vec<u8> = match nonce {
        Some(n) => n.to_vec(),
        None => {
            let mut bytes = vec![0u8; 32];
            OsRng.fill_bytes(&mut bytes);
            bytes
        }
    };
    let mut buf = Vec::with_capacity(24 + salt.len() + subject_secret.len());
    buf.extend_from_slice(b"hidingface:subject:v1:");
    buf.extend_from_slice(&salt);
    buf.push(b':');
    buf.extend_from_slice(subject_secret.as_bytes());
    let digest = hash_hex(&buf, hash_alg)?;
    Ok((digest, hex::encode(&salt)))
}

#[derive(Debug, Clone)]
pub struct KeyPair {
    pub private_key_b64: String,
    pub public_key_b64: String,
    pub sig_alg: String,
}

impl KeyPair {
    pub fn generate(sig_alg: &str) -> Result<Self, CryptoError> {
        match sig_alg.trim().to_ascii_lowercase().as_str() {
            DEFAULT_SIG_ALG => {
                let sk = SigningKey::generate(&mut OsRng);
                let vk = sk.verifying_key();
                Ok(Self {
                    private_key_b64: B64.encode(sk.to_bytes()),
                    public_key_b64: B64.encode(vk.to_bytes()),
                    sig_alg: DEFAULT_SIG_ALG.to_string(),
                })
            }
            PQ_SIG_ALG => {
                let mut seed = [0u8; 32];
                OsRng.fill_bytes(&mut seed);
                let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
                Ok(Self {
                    private_key_b64: B64.encode(seed),
                    public_key_b64: B64.encode(pk.into_bytes()),
                    sig_alg: PQ_SIG_ALG.to_string(),
                })
            }
            HYBRID_PQ_SIG_ALG => {
                let ed_sk = SigningKey::generate(&mut OsRng);
                let ed_vk = ed_sk.verifying_key();
                let mut pq_seed = [0u8; 32];
                OsRng.fill_bytes(&mut pq_seed);
                let (pq_pk, _pq_sk) = ml_dsa_65::KG::keygen_from_seed(&pq_seed);
                let mut priv_combined = Vec::with_capacity(64);
                priv_combined.extend_from_slice(&ed_sk.to_bytes());
                priv_combined.extend_from_slice(&pq_seed);
                let mut pub_combined = Vec::with_capacity(ED25519_PUB_LEN + ml_dsa_65::PK_LEN);
                pub_combined.extend_from_slice(&ed_vk.to_bytes());
                pub_combined.extend_from_slice(&pq_pk.into_bytes());
                Ok(Self {
                    private_key_b64: B64.encode(&priv_combined),
                    public_key_b64: B64.encode(&pub_combined),
                    sig_alg: HYBRID_PQ_SIG_ALG.to_string(),
                })
            }
            other => Err(CryptoError::UnsupportedSignature(other.to_string())),
        }
    }

    pub fn fingerprint(&self) -> Result<String, CryptoError> {
        let raw = B64
            .decode(&self.public_key_b64)
            .map_err(|e| CryptoError::InvalidMaterial(e.to_string()))?;
        Ok(sha256_hex(&raw)[..16].to_string())
    }
}

fn sign_mldsa65_from_seed(seed_bytes: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidMaterial("ML-DSA-65 private seed must be 32 bytes".into()))?;
    let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let sig = sk
        .try_sign(msg, &[])
        .map_err(|e| CryptoError::InvalidMaterial(format!("ML-DSA-65 signing failed: {e}")))?;
    Ok(sig.to_vec())
}

fn verify_mldsa65_raw(pk_bytes: &[u8], sig_bytes: &[u8], msg: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; ml_dsa_65::PK_LEN], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ml_dsa_65::SIG_LEN], _> = sig_bytes.try_into() else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pk.verify(msg, &sig_arr, &[])
}

pub fn sign_payload(payload: &Value, private_key_b64: &str, sig_alg: &str) -> Result<String, CryptoError> {
    let msg = canonical_json_bytes(payload);
    let raw_priv = B64
        .decode(private_key_b64)
        .map_err(|e| CryptoError::InvalidMaterial(e.to_string()))?;
    match sig_alg.trim().to_ascii_lowercase().as_str() {
        DEFAULT_SIG_ALG => {
            let key_arr: [u8; ED25519_PRIV_LEN] = raw_priv
                .try_into()
                .map_err(|_| CryptoError::InvalidMaterial("Ed25519 private key must be 32 bytes".into()))?;
            let sk = SigningKey::from_bytes(&key_arr);
            let sig = sk.sign(&msg);
            Ok(B64.encode(sig.to_bytes()))
        }
        PQ_SIG_ALG => {
            let sig = sign_mldsa65_from_seed(&raw_priv, &msg)?;
            Ok(B64.encode(&sig))
        }
        HYBRID_PQ_SIG_ALG => {
            if raw_priv.len() != ED25519_PRIV_LEN + 32 {
                return Err(CryptoError::InvalidMaterial(
                    "Hybrid ed25519+ml-dsa-65 private key must be 64 bytes".into(),
                ));
            }
            let ed_arr: [u8; ED25519_PRIV_LEN] = raw_priv[..ED25519_PRIV_LEN]
                .try_into()
                .map_err(|_| CryptoError::InvalidMaterial("Invalid Ed25519 key slice".into()))?;
            let ed_sig = SigningKey::from_bytes(&ed_arr).sign(&msg);
            let pq_sig = sign_mldsa65_from_seed(&raw_priv[ED25519_PRIV_LEN..], &msg)?;
            let mut combined = Vec::with_capacity(ED25519_SIG_LEN + pq_sig.len());
            combined.extend_from_slice(&ed_sig.to_bytes());
            combined.extend_from_slice(&pq_sig);
            Ok(B64.encode(&combined))
        }
        other => Err(CryptoError::UnsupportedSignature(other.to_string())),
    }
}

/// Fail-closed signature verification over canonical JSON bytes.
/// Returns `Err(UnsupportedSignature)` for unknown algorithms; `Ok(false)` for invalid signatures.
pub fn verify_payload(
    payload: &Value,
    signature_b64: &str,
    public_key_b64: &str,
    sig_alg: &str,
) -> Result<bool, CryptoError> {
    let alg = sig_alg.trim().to_ascii_lowercase();
    if !matches!(alg.as_str(), DEFAULT_SIG_ALG | PQ_SIG_ALG | HYBRID_PQ_SIG_ALG) {
        return Err(CryptoError::UnsupportedSignature(alg));
    }
    if signature_b64.is_empty() || public_key_b64.is_empty() {
        return Ok(false);
    }
    let Ok(raw_pub) = B64.decode(public_key_b64) else {
        return Ok(false);
    };
    let Ok(raw_sig) = B64.decode(signature_b64) else {
        return Ok(false);
    };
    let msg = canonical_json_bytes(payload);

    match alg.as_str() {
        DEFAULT_SIG_ALG => {
            let Ok(pk_arr): Result<[u8; ED25519_PUB_LEN], _> = raw_pub.try_into() else {
                return Ok(false);
            };
            let Ok(sig_arr): Result<[u8; ED25519_SIG_LEN], _> = raw_sig.try_into() else {
                return Ok(false);
            };
            let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
                return Ok(false);
            };
            Ok(vk.verify(&msg, &EdSignature::from_bytes(&sig_arr)).is_ok())
        }
        PQ_SIG_ALG => Ok(verify_mldsa65_raw(&raw_pub, &raw_sig, &msg)),
        HYBRID_PQ_SIG_ALG => {
            if raw_pub.len() != ED25519_PUB_LEN + ml_dsa_65::PK_LEN
                || raw_sig.len() != ED25519_SIG_LEN + ml_dsa_65::SIG_LEN
            {
                return Ok(false);
            }
            let Ok(ed_pk_arr): Result<[u8; ED25519_PUB_LEN], _> = raw_pub[..ED25519_PUB_LEN].try_into() else {
                return Ok(false);
            };
            let Ok(ed_sig_arr): Result<[u8; ED25519_SIG_LEN], _> = raw_sig[..ED25519_SIG_LEN].try_into() else {
                return Ok(false);
            };
            let Ok(ed_vk) = VerifyingKey::from_bytes(&ed_pk_arr) else {
                return Ok(false);
            };
            if ed_vk.verify(&msg, &EdSignature::from_bytes(&ed_sig_arr)).is_err() {
                return Ok(false);
            }
            Ok(verify_mldsa65_raw(
                &raw_pub[ED25519_PUB_LEN..],
                &raw_sig[ED25519_SIG_LEN..],
                &msg,
            ))
        }
        _ => Err(CryptoError::UnsupportedSignature(alg)),
    }
}
