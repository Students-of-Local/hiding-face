#![forbid(unsafe_code)]

//! Adaptive declarative compliance policy engine with strictest-wins lattice
//! composition and cryptographic signature verification.

use crate::crypto::{verify_payload, DEFAULT_SIG_ALG};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("{0}")]
    Invalid(String),
    #[error("Policy signature verification failed: {0}")]
    Signature(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceTier {
    Open,
    Covered,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferAction {
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceLevel {
    None,
    KycL1,
    KycL2,
    Institutional,
}

impl AssuranceLevel {
    pub fn rank(self) -> u8 {
        match self {
            Self::None => 0,
            Self::KycL1 => 1,
            Self::KycL2 => 2,
            Self::Institutional => 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierThresholds {
    #[serde(default = "default_min_params")]
    pub min_parameters_billions: f64,
    #[serde(default = "default_min_flops")]
    pub min_training_flops_exponent: f64,
}

fn default_min_params() -> f64 {
    100.0
}
fn default_min_flops() -> f64 {
    26.0
}
fn default_true() -> bool {
    true
}
fn default_assurance() -> AssuranceLevel {
    AssuranceLevel::KycL1
}
fn default_ttl() -> u64 {
    86400
}
fn default_version() -> String {
    "1.0.0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRulepack {
    pub policy_id: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub effective_date: String,
    #[serde(default)]
    pub source_reference: String,
    #[serde(default = "default_true")]
    pub fail_closed_on_missing_metadata: bool,
    #[serde(default = "default_true")]
    pub require_attestation_for_covered_upload: bool,
    #[serde(default = "default_true")]
    pub require_attestation_for_covered_download: bool,
    #[serde(default)]
    pub refuse_all_covered_models: bool,
    #[serde(default = "default_true")]
    pub block_unsafe_weight_formats: bool,
    #[serde(default)]
    pub allowed_weight_extensions: BTreeSet<String>,
    #[serde(default)]
    pub blocked_weight_extensions: BTreeSet<String>,
    #[serde(default)]
    pub covered_origin_countries: BTreeSet<String>,
    #[serde(default)]
    pub covered_categories: BTreeSet<String>,
    #[serde(default = "default_thresholds")]
    pub frontier_thresholds: FrontierThresholds,
    #[serde(default = "default_assurance")]
    pub minimum_assurance_level: AssuranceLevel,
    #[serde(default = "default_ttl")]
    pub max_attestation_ttl_seconds: u64,
}

fn default_thresholds() -> FrontierThresholds {
    FrontierThresholds {
        min_parameters_billions: default_min_params(),
        min_training_flops_exponent: default_min_flops(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelMetadata {
    pub model_id: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub license: String,
    pub origin_country: String,
    pub parameters_billions: Option<f64>,
    pub training_flops_exponent: Option<f64>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub publisher_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub tier: ComplianceTier,
    pub attestation_required: bool,
    pub allowed: bool,
    pub policy_id: String,
    pub reasons: Vec<String>,
    pub minimum_assurance: AssuranceLevel,
}

/// Compose multiple jurisdiction rulepacks using strictest-wins lattice semantics.
pub fn compose_policies(policies: &[PolicyRulepack]) -> Result<PolicyRulepack, PolicyError> {
    if policies.is_empty() {
        return Err(PolicyError::Invalid("compose_policies requires at least one policy.".into()));
    }
    if policies.len() == 1 {
        return Ok(policies[0].clone());
    }
    let unique_ids: BTreeSet<String> = policies.iter().map(|p| p.policy_id.clone()).collect();
    let policy_id = if unique_ids.len() == 1 {
        unique_ids.into_iter().next().unwrap_or_default()
    } else {
        format!("composed:{}", unique_ids.into_iter().collect::<Vec<_>>().join("+"))
    };

    let mut blocked_ext: BTreeSet<String> = BTreeSet::new();
    let mut covered_countries: BTreeSet<String> = BTreeSet::new();
    let mut covered_categories: BTreeSet<String> = BTreeSet::new();
    let mut titles: BTreeSet<String> = BTreeSet::new();
    let mut dates: BTreeSet<String> = BTreeSet::new();
    let mut refs: BTreeSet<String> = BTreeSet::new();

    for p in policies {
        for e in &p.blocked_weight_extensions {
            blocked_ext.insert(e.to_ascii_lowercase());
        }
        for c in &p.covered_origin_countries {
            covered_countries.insert(c.to_ascii_uppercase());
        }
        for cat in &p.covered_categories {
            covered_categories.insert(cat.to_ascii_lowercase());
        }
        if !p.title.is_empty() {
            titles.insert(p.title.clone());
        }
        if !p.effective_date.is_empty() {
            dates.insert(p.effective_date.clone());
        }
        if !p.source_reference.is_empty() {
            refs.insert(p.source_reference.clone());
        }
    }

    let non_empty_allowed: Vec<BTreeSet<String>> = policies
        .iter()
        .filter(|p| !p.allowed_weight_extensions.is_empty())
        .map(|p| p.allowed_weight_extensions.iter().map(|e| e.to_ascii_lowercase()).collect())
        .collect();
    let allowed_ext: BTreeSet<String> = if let Some(first) = non_empty_allowed.first() {
        first
            .iter()
            .filter(|ext| non_empty_allowed.iter().all(|set| set.contains(*ext)) && !blocked_ext.contains(*ext))
            .cloned()
            .collect()
    } else {
        BTreeSet::new()
    };

    let min_params = policies
        .iter()
        .map(|p| p.frontier_thresholds.min_parameters_billions)
        .fold(f64::INFINITY, f64::min);
    let min_flops = policies
        .iter()
        .map(|p| p.frontier_thresholds.min_training_flops_exponent)
        .fold(f64::INFINITY, f64::min);
    let min_ttl = policies.iter().map(|p| p.max_attestation_ttl_seconds).min().unwrap_or(86400);
    let strictest_assurance = policies
        .iter()
        .map(|p| p.minimum_assurance_level)
        .max_by_key(|a| a.rank())
        .unwrap_or(AssuranceLevel::KycL1);

    Ok(PolicyRulepack {
        policy_id,
        version: "1.0.0".to_string(),
        title: titles.into_iter().collect::<Vec<_>>().join(" + "),
        effective_date: dates.into_iter().next_back().unwrap_or_default(),
        source_reference: refs.into_iter().collect::<Vec<_>>().join("; "),
        fail_closed_on_missing_metadata: policies.iter().any(|p| p.fail_closed_on_missing_metadata),
        require_attestation_for_covered_upload: policies.iter().any(|p| p.require_attestation_for_covered_upload),
        require_attestation_for_covered_download: policies.iter().any(|p| p.require_attestation_for_covered_download),
        refuse_all_covered_models: policies.iter().any(|p| p.refuse_all_covered_models),
        block_unsafe_weight_formats: policies.iter().any(|p| p.block_unsafe_weight_formats),
        allowed_weight_extensions: allowed_ext,
        blocked_weight_extensions: blocked_ext,
        covered_origin_countries: covered_countries,
        covered_categories,
        frontier_thresholds: FrontierThresholds {
            min_parameters_billions: min_params,
            min_training_flops_exponent: min_flops,
        },
        minimum_assurance_level: strictest_assurance,
        max_attestation_ttl_seconds: min_ttl,
    })
}

pub fn evaluate_metadata(
    meta: &ModelMetadata,
    policy: &PolicyRulepack,
    action: TransferAction,
    unsafe_files: &[String],
) -> PolicyDecision {
    if policy.block_unsafe_weight_formats && !unsafe_files.is_empty() {
        return PolicyDecision {
            tier: ComplianceTier::Blocked,
            attestation_required: false,
            allowed: false,
            policy_id: policy.policy_id.clone(),
            reasons: unsafe_files
                .iter()
                .map(|f| format!("Unsafe weight file blocked: {f}"))
                .collect(),
            minimum_assurance: AssuranceLevel::None,
        };
    }

    let mut triggers: Vec<String> = Vec::new();
    let origin = meta.origin_country.trim().to_ascii_uppercase();
    if origin.is_empty() || origin == "UNKNOWN" || origin == "UNSPECIFIED" {
        if policy.fail_closed_on_missing_metadata {
            triggers.push("Missing origin_country triggers fail-closed covered classification.".into());
        }
    } else if policy.covered_origin_countries.iter().any(|c| c.eq_ignore_ascii_case(&origin)) {
        triggers.push(format!("Origin country '{origin}' is listed in covered_origin_countries."));
    }

    match meta.parameters_billions {
        None => {
            if policy.fail_closed_on_missing_metadata {
                triggers.push("Missing parameters_billions triggers fail-closed covered classification.".into());
            }
        }
        Some(params) if params >= policy.frontier_thresholds.min_parameters_billions => {
            triggers.push(format!(
                "Parameter count ({params}B) meets or exceeds frontier threshold ({}B).",
                policy.frontier_thresholds.min_parameters_billions
            ));
        }
        _ => {}
    }

    if let Some(flops) = meta.training_flops_exponent {
        if flops >= policy.frontier_thresholds.min_training_flops_exponent {
            triggers.push(format!(
                "Training compute (10^{flops} FLOPs) meets or exceeds threshold (10^{}).",
                policy.frontier_thresholds.min_training_flops_exponent
            ));
        }
    }

    let matched_cats: Vec<String> = meta
        .categories
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| policy.covered_categories.contains(c))
        .collect();
    if !matched_cats.is_empty() {
        triggers.push(format!(
            "Model category matches covered scope: {}.",
            matched_cats.join(", ")
        ));
    }

    if !triggers.is_empty() {
        if policy.refuse_all_covered_models {
            triggers.push("Active policy refuses all covered models locally.".into());
            return PolicyDecision {
                tier: ComplianceTier::Blocked,
                attestation_required: true,
                allowed: false,
                policy_id: policy.policy_id.clone(),
                reasons: triggers,
                minimum_assurance: policy.minimum_assurance_level,
            };
        }
        let req = match action {
            TransferAction::Upload => policy.require_attestation_for_covered_upload,
            TransferAction::Download => policy.require_attestation_for_covered_download,
        };
        return PolicyDecision {
            tier: ComplianceTier::Covered,
            attestation_required: req,
            allowed: true,
            policy_id: policy.policy_id.clone(),
            reasons: triggers,
            minimum_assurance: if req {
                policy.minimum_assurance_level
            } else {
                AssuranceLevel::None
            },
        };
    }

    PolicyDecision {
        tier: ComplianceTier::Open,
        attestation_required: false,
        allowed: true,
        policy_id: policy.policy_id.clone(),
        reasons: vec![
            "Model is below frontier thresholds and outside covered jurisdictions and categories.".into(),
        ],
        minimum_assurance: AssuranceLevel::None,
    }
}

pub fn verify_policy_signature(
    policy_json: &Value,
    trusted_public_keys: Option<&BTreeSet<String>>,
) -> Result<(), PolicyError> {
    let Some(obj) = policy_json.as_object() else {
        return Err(PolicyError::Signature("Policy payload must be a JSON object.".into()));
    };
    let Some(sig_block) = obj.get("policy_signature").and_then(|v| v.as_object()) else {
        return Err(PolicyError::Signature("Missing 'policy_signature' block.".into()));
    };
    let pub_key = sig_block
        .get("public_key")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let sig_alg = sig_block
        .get("sig_alg")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_SIG_ALG)
        .trim();
    let signature = sig_block
        .get("signature")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();

    if pub_key.is_empty() || signature.is_empty() {
        return Err(PolicyError::Signature("Empty public_key or signature.".into()));
    }
    if let Some(trusted) = trusted_public_keys {
        if !trusted.contains(pub_key) {
            return Err(PolicyError::Signature("Signer public key is not trusted.".into()));
        }
    }

    let mut body = obj.clone();
    body.remove("policy_signature");
    let ok = verify_payload(&Value::Object(body), signature, pub_key, sig_alg)
        .map_err(|e| PolicyError::Signature(e.to_string()))?;
    if !ok {
        return Err(PolicyError::Signature("Cryptographic signature mismatch.".into()));
    }
    Ok(())
}
