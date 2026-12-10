#![forbid(unsafe_code)]

//! Zero-PII Compliance Attestation Token verification and fail-closed revocation lists.

use crate::crypto::{sha256_hex, verify_payload, DEFAULT_SIG_ALG};
use crate::policy::{AssuranceLevel, TransferAction};
use crate::security::validate_digest_hex;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const MAX_CLOCK_SKEW_SECONDS: i64 = 120;

const FORBIDDEN_PII_KEYS: &[&str] = &[
    "name",
    "full_name",
    "first_name",
    "last_name",
    "email",
    "phone",
    "ssn",
    "passport",
    "address",
    "dob",
    "date_of_birth",
    "ip",
    "ip_address",
    "government_id",
];

#[derive(Debug, Error)]
pub enum AttestationError {
    #[error("{0}")]
    Rejected(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceAttestationToken {
    pub token_id: String,
    pub issuer_id: String,
    pub key_id: String,
    pub assurance_level: AssuranceLevel,
    pub jurisdiction_cleared: bool,
    pub subject_commitment: String,
    pub scopes: Vec<TransferAction>,
    pub issued_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub signature: String,
    #[serde(default = "default_sig_alg")]
    pub sig_alg: String,
}

fn default_sig_alg() -> String {
    DEFAULT_SIG_ALG.to_string()
}

impl ComplianceAttestationToken {
    /// Parse a token from JSON while strictly rejecting any PII fields at the boundary.
    pub fn from_json_strict(value: &Value) -> Result<Self, AttestationError> {
        let Some(map) = value.as_object() else {
            return Err(AttestationError::Rejected("Attestation token must be a JSON object.".into()));
        };
        for key in map.keys() {
            let lower = key.to_ascii_lowercase();
            if FORBIDDEN_PII_KEYS.contains(&lower.as_str()) {
                return Err(AttestationError::Rejected(format!(
                    "Attestation token rejected: forbidden PII field '{lower}' present."
                )));
            }
        }
        serde_json::from_value(value.clone())
            .map_err(|e| AttestationError::Rejected(format!("Malformed attestation token: {e}")))
    }

    pub fn signable_payload(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("token_id".into(), json!(self.token_id));
        obj.insert("issuer_id".into(), json!(self.issuer_id));
        obj.insert("key_id".into(), json!(self.key_id));
        obj.insert("assurance_level".into(), json!(self.assurance_level));
        obj.insert("jurisdiction_cleared".into(), json!(self.jurisdiction_cleared));
        obj.insert("subject_commitment".into(), json!(self.subject_commitment.to_ascii_lowercase()));
        obj.insert("scopes".into(), json!(self.scopes));
        obj.insert("issued_at".into(), json!(self.issued_at));
        obj.insert("expires_at".into(), json!(self.expires_at));
        if self.sig_alg.trim().to_ascii_lowercase() != DEFAULT_SIG_ALG {
            obj.insert("sig_alg".into(), json!(self.sig_alg.trim().to_ascii_lowercase()));
        }
        Value::Object(obj)
    }
}

#[derive(Debug, Default, Clone)]
pub struct TrustedIssuerRegistry {
    keys: BTreeMap<(String, String), String>,
}

impl TrustedIssuerRegistry {
    pub fn add_key(&mut self, issuer_id: &str, key_id: &str, public_key_b64: &str) {
        self.keys.insert(
            (issuer_id.to_string(), key_id.to_string()),
            public_key_b64.to_string(),
        );
    }

    pub fn get_public_key(&self, issuer_id: &str, key_id: &str) -> Option<&str> {
        self.keys
            .get(&(issuer_id.to_string(), key_id.to_string()))
            .map(|s| s.as_str())
    }
}

#[derive(Debug, Default, Clone)]
pub struct RevocationList {
    pub revoked_tokens: BTreeSet<String>,
    pub revoked_issuers: BTreeSet<(String, String)>,
    pub revoked_publishers: BTreeSet<String>,
}

impl RevocationList {
    pub fn revoke_token(&mut self, token_id: &str) {
        self.revoked_tokens.insert(token_id.trim().to_string());
    }

    pub fn revoke_issuer_key(&mut self, issuer_id: &str, key_id: &str) {
        self.revoked_issuers
            .insert((issuer_id.trim().to_string(), key_id.trim().to_string()));
    }

    pub fn revoke_publisher(&mut self, key_or_fp: &str) {
        self.revoked_publishers.insert(key_or_fp.trim().to_string());
    }

    pub fn is_token_revoked(&self, token_id: &str) -> bool {
        self.revoked_tokens.contains(token_id.trim())
    }

    pub fn is_issuer_revoked(&self, issuer_id: &str, key_id: &str) -> bool {
        let iid = issuer_id.trim().to_string();
        let kid = key_id.trim().to_string();
        self.revoked_issuers.contains(&(iid.clone(), kid))
            || self.revoked_issuers.contains(&(iid, "*".to_string()))
    }

    pub fn is_publisher_revoked(&self, public_key_b64: &str) -> bool {
        let cleaned = public_key_b64.trim();
        if cleaned.is_empty() {
            return false;
        }
        if self.revoked_publishers.contains(cleaned) {
            return true;
        }
        if let Ok(raw) = B64.decode(cleaned) {
            let fp = &sha256_hex(&raw)[..16];
            return self.revoked_publishers.contains(fp);
        }
        false
    }
}

pub fn verify_attestation_token(
    token: &ComplianceAttestationToken,
    registry: &TrustedIssuerRegistry,
    required_action: TransferAction,
    minimum_assurance: AssuranceLevel,
    max_ttl_seconds: i64,
    now: i64,
    revocations: Option<&RevocationList>,
) -> Result<(), AttestationError> {
    if let Some(rev) = revocations {
        if rev.is_token_revoked(&token.token_id) {
            return Err(AttestationError::Rejected(format!(
                "Attestation token '{}' has been revoked.",
                token.token_id
            )));
        }
        if rev.is_issuer_revoked(&token.issuer_id, &token.key_id) {
            return Err(AttestationError::Rejected(format!(
                "Attestation issuer '{}' (key '{}') has been revoked.",
                token.issuer_id, token.key_id
            )));
        }
    }

    let Some(pub_key) = registry.get_public_key(&token.issuer_id, &token.key_id) else {
        return Err(AttestationError::Rejected(format!(
            "Issuer '{}' (key '{}') is not in trusted issuer registry.",
            token.issuer_id, token.key_id
        )));
    };

    let sig_ok = verify_payload(&token.signable_payload(), &token.signature, pub_key, &token.sig_alg)
        .map_err(|e| AttestationError::Rejected(e.to_string()))?;
    if !sig_ok {
        return Err(AttestationError::Rejected(format!(
            "Attestation '{}' signature verification failed.",
            token.sig_alg
        )));
    }
    if !token.jurisdiction_cleared {
        return Err(AttestationError::Rejected("Jurisdiction clearance not granted.".into()));
    }
    if !token.scopes.contains(&required_action) {
        return Err(AttestationError::Rejected("Token scope does not cover required action.".into()));
    }
    if token.assurance_level.rank() < minimum_assurance.rank() {
        return Err(AttestationError::Rejected("Token assurance level below minimum.".into()));
    }
    if token.issued_at > now + MAX_CLOCK_SKEW_SECONDS {
        return Err(AttestationError::Rejected("Token issued_at is in the future.".into()));
    }
    if token.expires_at <= now {
        return Err(AttestationError::Rejected("Token has expired.".into()));
    }
    if token.expires_at - token.issued_at > max_ttl_seconds {
        return Err(AttestationError::Rejected("Token lifetime exceeds policy maximum.".into()));
    }
    validate_digest_hex(&token.subject_commitment)
        .map_err(|e| AttestationError::Rejected(e.to_string()))?;
    Ok(())
}
