#![forbid(unsafe_code)]

//! Decentralized VCS M-of-N maintainer quorum, K-of-M CI attestation, and
//! unmodified ARSI/Pi agent bundle root verification in memory-safe Rust.

use crate::crypto::{
    canonical_json_bytes, compute_merkle_root, hash_hex, verify_payload, DEFAULT_HASH_ALG,
    DEFAULT_SIG_ALG,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VcsError {
    #[error("{0}")]
    Rejected(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyIdentity {
    pub actor_id: String,
    pub public_key_b64: String,
    #[serde(default = "default_sig_alg")]
    pub sig_alg: String,
}

fn default_sig_alg() -> String {
    DEFAULT_SIG_ALG.to_string()
}

fn default_hash_alg() -> String {
    DEFAULT_HASH_ALG.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceState {
    pub quorum_threshold: usize,
    pub ci_quorum_threshold: usize,
    #[serde(default)]
    pub maintainers: BTreeMap<String, KeyIdentity>,
    #[serde(default)]
    pub ci_verifiers: BTreeMap<String, KeyIdentity>,
    #[serde(default)]
    pub approved_agent_roots: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CIAttestation {
    pub commit_hash: String,
    pub verifier_id: String,
    pub malware_scan_passed: bool,
    pub tests_passed: bool,
    pub tests_count: u64,
    pub baseline_tests_count: u64,
    pub amorphous_passed: bool,
    pub zero_regressions: bool,
    pub timestamp: i64,
    #[serde(default)]
    pub signature: String,
    #[serde(default = "default_sig_alg")]
    pub sig_alg: String,
}

impl CIAttestation {
    pub fn signable_payload(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("commit_hash".into(), json!(self.commit_hash.to_ascii_lowercase()));
        map.insert("verifier_id".into(), json!(self.verifier_id));
        map.insert("malware_scan_passed".into(), json!(self.malware_scan_passed));
        map.insert("tests_passed".into(), json!(self.tests_passed));
        map.insert("tests_count".into(), json!(self.tests_count));
        map.insert("baseline_tests_count".into(), json!(self.baseline_tests_count));
        map.insert("amorphous_passed".into(), json!(self.amorphous_passed));
        map.insert("zero_regressions".into(), json!(self.zero_regressions));
        map.insert("timestamp".into(), json!(self.timestamp));
        if self.sig_alg.trim().to_ascii_lowercase() != DEFAULT_SIG_ALG {
            map.insert("sig_alg".into(), json!(self.sig_alg.trim().to_ascii_lowercase()));
        }
        Value::Object(map)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintainerSig {
    #[serde(default = "default_sig_alg")]
    pub sig_alg: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VcsCommit {
    pub parent_hash: String,
    pub tree_root: String,
    pub kind: String,
    pub author_id: String,
    pub message: String,
    pub timestamp: i64,
    pub file_hashes: BTreeMap<String, String>,
    #[serde(default = "default_hash_alg")]
    pub hash_alg: String,
    #[serde(default)]
    pub governance_update: Option<Value>,
    #[serde(default)]
    pub commit_hash: String,
    #[serde(default)]
    pub maintainer_signatures: BTreeMap<String, MaintainerSig>,
    #[serde(default)]
    pub ci_attestations: Vec<CIAttestation>,
}

impl VcsCommit {
    pub fn core_body(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("parent_hash".into(), json!(self.parent_hash.to_ascii_lowercase()));
        map.insert("tree_root".into(), json!(self.tree_root.to_ascii_lowercase()));
        map.insert("kind".into(), json!(self.kind));
        map.insert("author_id".into(), json!(self.author_id));
        map.insert("message".into(), json!(self.message));
        map.insert("timestamp".into(), json!(self.timestamp));
        map.insert("file_hashes".into(), json!(self.file_hashes));
        if self.hash_alg.trim().to_ascii_lowercase() != DEFAULT_HASH_ALG {
            map.insert("hash_alg".into(), json!(self.hash_alg.trim().to_ascii_lowercase()));
        }
        if let Some(gov_upd) = &self.governance_update {
            map.insert("governance_update".into(), gov_upd.clone());
        }
        Value::Object(map)
    }

    pub fn compute_hash(&self) -> Result<String, VcsError> {
        let bytes = canonical_json_bytes(&self.core_body());
        hash_hex(&bytes, &self.hash_alg).map_err(|e| VcsError::Rejected(e.to_string()))
    }
}

/// Verify commit hash, M-of-N maintainer quorum signatures, and K-of-M decentralized CI proofs.
pub fn verify_commit_quorum_and_ci(
    commit: &VcsCommit,
    governance: &GovernanceState,
    require_ci: bool,
) -> Result<(usize, usize), VcsError> {
    let expected_hash = commit.compute_hash()?;
    if commit.commit_hash.to_ascii_lowercase() != expected_hash {
        return Err(VcsError::Rejected(
            "Commit hash does not match canonical commit body.".into(),
        ));
    }

    let body = commit.core_body();
    let mut valid_maintainers: BTreeSet<String> = BTreeSet::new();
    for (mid, sig_obj) in &commit.maintainer_signatures {
        let Some(ident) = governance.maintainers.get(mid) else {
            continue;
        };
        if sig_obj.sig_alg.trim().to_ascii_lowercase() != ident.sig_alg.trim().to_ascii_lowercase() {
            continue;
        }
        if matches!(
            verify_payload(&body, &sig_obj.signature, &ident.public_key_b64, &ident.sig_alg),
            Ok(true)
        ) {
            valid_maintainers.insert(mid.clone());
        }
    }
    if valid_maintainers.len() < governance.quorum_threshold {
        return Err(VcsError::Rejected(format!(
            "Maintainer quorum not met: {} < required {}.",
            valid_maintainers.len(),
            governance.quorum_threshold
        )));
    }

    let mut valid_verifiers: BTreeSet<String> = BTreeSet::new();
    if require_ci && governance.ci_quorum_threshold > 0 {
        for att in &commit.ci_attestations {
            if att.commit_hash.to_ascii_lowercase() != expected_hash {
                continue;
            }
            let Some(v_ident) = governance.ci_verifiers.get(&att.verifier_id) else {
                continue;
            };
            if att.sig_alg.trim().to_ascii_lowercase() != v_ident.sig_alg.trim().to_ascii_lowercase() {
                continue;
            }
            if !(att.malware_scan_passed
                && att.tests_passed
                && att.amorphous_passed
                && att.zero_regressions
                && att.tests_count >= att.baseline_tests_count)
            {
                continue;
            }
            if matches!(
                verify_payload(
                    &att.signable_payload(),
                    &att.signature,
                    &v_ident.public_key_b64,
                    &v_ident.sig_alg
                ),
                Ok(true)
            ) {
                valid_verifiers.insert(att.verifier_id.clone());
            }
        }
        if valid_verifiers.len() < governance.ci_quorum_threshold {
            return Err(VcsError::Rejected(format!(
                "Decentralized CI quorum not met: {} < required {}.",
                valid_verifiers.len(),
                governance.ci_quorum_threshold
            )));
        }
    }

    Ok((valid_maintainers.len(), valid_verifiers.len()))
}

/// Deterministic Pi/ARSI agent bundle root matching Python `compute_agent_bundle_root`.
pub fn compute_agent_bundle_root(
    base_model_merkle_root: &str,
    system_prompt: &str,
    tool_names: &[&str],
    lora_merkle_root: &str,
    harness_version: &str,
) -> Result<String, VcsError> {
    let mut sorted_tools: Vec<&str> = tool_names.to_vec();
    sorted_tools.sort_unstable();
    let tools_json = canonical_json_bytes(&json!(sorted_tools));
    let leaves = vec![
        hash_hex(format!("harness:{harness_version}").as_bytes(), "sha256")
            .map_err(|e| VcsError::Rejected(e.to_string()))?,
        hash_hex(
            format!("base:{}", base_model_merkle_root.to_ascii_lowercase()).as_bytes(),
            "sha256",
        )
        .map_err(|e| VcsError::Rejected(e.to_string()))?,
        hash_hex(
            format!("lora:{}", lora_merkle_root.to_ascii_lowercase()).as_bytes(),
            "sha256",
        )
        .map_err(|e| VcsError::Rejected(e.to_string()))?,
        hash_hex(format!("prompt:{system_prompt}").as_bytes(), "sha256")
            .map_err(|e| VcsError::Rejected(e.to_string()))?,
        hash_hex(&tools_json, "sha256").map_err(|e| VcsError::Rejected(e.to_string()))?,
    ];
    compute_merkle_root(&leaves, "sha256").map_err(|e| VcsError::Rejected(e.to_string()))
}
