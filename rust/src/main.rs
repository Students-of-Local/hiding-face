#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Standalone memory-safe `hidf` CLI binary for Hiding Face Protocol v1.
//!
//! Zero external runtime dependencies: verifies manifests, composes
//! multi-jurisdiction policy rulepacks, checks post-quantum capabilities,
//! and audits cross-language conformance vectors directly from a static binary.

use hidingface_core::crypto::{
    compute_merkle_root, hash_hex, supported_hash_algorithms, supported_signature_algorithms,
    verify_payload, DEFAULT_HASH_ALG, DEFAULT_SIG_ALG,
};
use hidingface_core::policy::{compose_policies, PolicyRulepack};
use hidingface_core::security::{sanitize_relative_path, validate_model_id, validate_schema_version};
use hidingface_core::vcs::{verify_commit_quorum_and_ci, GovernanceState, VcsCommit};
use hidingface_core::{DONATION_EVM_ADDRESS, PROTOCOL_VERSION, SUPPORTED_SCHEMA_MAJOR};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "hidf (Hiding Face Rust core v{})\n\n\
         USAGE:\n\
           hidf capabilities\n\
           hidf verify-manifest <manifest.hfm.json>\n\
           hidf verify-commit <commit.json> <governance.json>\n\
           hidf hash-tree <directory> [hash_alg]\n\
           hidf policy-compose <policy1.json> <policy2.json> [...]\n\
           hidf donate\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_capabilities() -> ExitCode {
    let out = json!({
        "implementation": "rust-hidingface-core",
        "version": env!("CARGO_PKG_VERSION"),
        "protocol_versions": [PROTOCOL_VERSION],
        "schema_major": SUPPORTED_SCHEMA_MAJOR,
        "hash_algorithms": supported_hash_algorithms(),
        "signature_algorithms": supported_signature_algorithms(),
        "post_quantum_native": true,
        "memory_safe_forbid_unsafe": true,
        "zero_pii_logging": true,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    ExitCode::SUCCESS
}

fn cmd_donate() -> ExitCode {
    let out = json!({
        "project": "Hiding Face",
        "purpose": "Voluntary legal maintenance, compliance tracking, and open-source upkeep of the Hiding Face framework only. No hosted models, relays, or services are sold or granted.",
        "evm_address": DONATION_EVM_ADDRESS,
        "networks": ["Ethereum", "Base", "Arbitrum", "Optimism", "Polygon"],
        "ethereum_uri": format!("ethereum:{DONATION_EVM_ADDRESS}"),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    ExitCode::SUCCESS
}

fn cmd_verify_manifest(path: &str) -> ExitCode {
    let Ok(raw) = fs::read_to_string(path) else {
        eprintln!("error: could not read manifest file '{path}'");
        return ExitCode::FAILURE;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        eprintln!("error: invalid JSON in '{path}'");
        return ExitCode::FAILURE;
    };
    let Some(obj) = val.as_object() else {
        eprintln!("error: manifest must be a JSON object");
        return ExitCode::FAILURE;
    };

    let mut errors: Vec<String> = Vec::new();
    let schema_ver = obj
        .get("schema_version")
        .and_then(|v| v.as_str())
        .unwrap_or("1.0");
    if let Err(e) = validate_schema_version(schema_ver) {
        errors.push(e.to_string());
    }

    let model_id = obj
        .get("metadata")
        .and_then(|m| m.get("model_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if let Err(e) = validate_model_id(model_id) {
        errors.push(e.to_string());
    }

    let hash_alg = obj
        .get("hash_alg")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_HASH_ALG);
    let sig_alg = obj
        .get("sig_alg")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_SIG_ALG);

    let pub_key = obj
        .get("publisher_public_key")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let signature = obj
        .get("signature")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if !pub_key.is_empty() || !signature.is_empty() {
        let mut signable = obj.clone();
        signable.remove("signature");
        match verify_payload(&Value::Object(signable), signature, pub_key, sig_alg) {
            Ok(true) => {}
            Ok(false) => errors.push(format!("Manifest '{sig_alg}' signature verification failed.")),
            Err(e) => errors.push(e.to_string()),
        }
    }

    let mut leaf_hashes: Vec<String> = Vec::new();
    if let Some(files) = obj.get("files").and_then(|v| v.as_array()) {
        for f in files {
            if let Some(p) = f.get("path").and_then(|v| v.as_str()) {
                if let Err(e) = sanitize_relative_path(p) {
                    errors.push(e.to_string());
                }
            }
            if let Some(chunks) = f.get("chunks").and_then(|v| v.as_array()) {
                for c in chunks {
                    if let Some(h) = c.get("sha256").and_then(|v| v.as_str()) {
                        leaf_hashes.push(h.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    let claimed_root = obj
        .get("merkle_root")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match compute_merkle_root(&leaf_hashes, hash_alg) {
        Ok(computed) if computed != claimed_root => {
            errors.push(format!(
                "Merkle root mismatch: manifest claims {claimed_root}, computed {computed}."
            ));
        }
        Err(e) => errors.push(e.to_string()),
        _ => {}
    }

    let valid = errors.is_empty();
    let out = json!({
        "model_id": model_id,
        "merkle_root": claimed_root,
        "hash_alg": hash_alg,
        "sig_alg": sig_alg,
        "valid": valid,
        "errors": errors,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    if valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_policy_compose(paths: &[String]) -> ExitCode {
    let mut loaded: Vec<PolicyRulepack> = Vec::new();
    for p in paths {
        let Ok(raw) = fs::read_to_string(p) else {
            eprintln!("error: could not read policy file '{p}'");
            return ExitCode::FAILURE;
        };
        let Ok(pol) = serde_json::from_str::<PolicyRulepack>(&raw) else {
            eprintln!("error: invalid policy JSON in '{p}'");
            return ExitCode::FAILURE;
        };
        loaded.push(pol);
    }
    match compose_policies(&loaded) {
        Ok(composed) => {
            println!("{}", serde_json::to_string_pretty(&composed).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_verify_commit(commit_path: &str, gov_path: &str) -> ExitCode {
    let Ok(c_raw) = fs::read_to_string(commit_path) else {
        eprintln!("error: could not read commit file '{commit_path}'");
        return ExitCode::FAILURE;
    };
    let Ok(g_raw) = fs::read_to_string(gov_path) else {
        eprintln!("error: could not read governance file '{gov_path}'");
        return ExitCode::FAILURE;
    };
    let Ok(commit) = serde_json::from_str::<VcsCommit>(&c_raw) else {
        eprintln!("error: invalid commit JSON");
        return ExitCode::FAILURE;
    };
    let Ok(gov) = serde_json::from_str::<GovernanceState>(&g_raw) else {
        eprintln!("error: invalid governance JSON");
        return ExitCode::FAILURE;
    };
    match verify_commit_quorum_and_ci(&commit, &gov, true) {
        Ok((m_count, ci_count)) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "valid": true,
                    "commit_hash": commit.commit_hash,
                    "valid_maintainer_sigs": m_count,
                    "valid_ci_attestations": ci_count,
                }))
                .unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn collect_source_tree(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir failed: {e}"))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if matches!(
            name,
            ".git" | ".venv" | "__pycache__" | ".pytest_cache" | "target" | "dist" | "build" | ".brand-proof"
        ) || name.ends_with(".egg-info")
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_source_tree(root, &path, out)?;
        } else if meta.is_file() && meta.len() <= 2 * 1024 * 1024 {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| format!(".{}", e.to_ascii_lowercase()))
                .unwrap_or_default();
            if matches!(
                ext.as_str(),
                ".py" | ".rs" | ".sh" | ".toml" | ".yml" | ".yaml" | ".json"
            ) {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| format!("strip_prefix failed: {e}"))?
                    .to_string_lossy()
                    .replace('\\', "/");
                let clean_rel = sanitize_relative_path(&rel).map_err(|e| e.to_string())?;
                let bytes = fs::read(&path).map_err(|e| format!("read '{clean_rel}' failed: {e}"))?;
                out.insert(clean_rel, bytes);
            }
        }
    }
    Ok(())
}

fn cmd_hash_tree(dir: &str, hash_alg: &str) -> ExitCode {
    let root = Path::new(dir);
    if !root.is_dir() {
        eprintln!("error: '{dir}' is not a directory");
        return ExitCode::FAILURE;
    }
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    if let Err(e) = collect_source_tree(root, root, &mut files) {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    let mut leaves: Vec<String> = Vec::with_capacity(files.len());
    for (rel, content) in &files {
        let Ok(blob_digest) = hash_hex(content, hash_alg) else {
            eprintln!("error: unsupported hash algorithm '{hash_alg}'");
            return ExitCode::FAILURE;
        };
        let entry_input = format!("{rel}:{blob_digest}");
        let Ok(entry_hash) = hash_hex(entry_input.as_bytes(), hash_alg) else {
            eprintln!("error: unsupported hash algorithm '{hash_alg}'");
            return ExitCode::FAILURE;
        };
        leaves.push(entry_hash);
    }
    match compute_merkle_root(&leaves, hash_alg) {
        Ok(root_hex) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "tree_root": root_hex,
                    "files_hashed": files.len(),
                    "hash_alg": hash_alg,
                    "implementation": "rust-hidingface-core",
                }))
                .unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::FAILURE;
    }
    match args[1].as_str() {
        "capabilities" => cmd_capabilities(),
        "donate" => cmd_donate(),
        "verify-manifest" if args.len() == 3 => cmd_verify_manifest(&args[2]),
        "verify-commit" if args.len() == 4 => cmd_verify_commit(&args[2], &args[3]),
        "hash-tree" if args.len() == 3 => cmd_hash_tree(&args[2], DEFAULT_HASH_ALG),
        "hash-tree" if args.len() == 4 => cmd_hash_tree(&args[2], &args[3]),
        "policy-compose" if args.len() >= 3 => cmd_policy_compose(&args[2..]),
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        _ => {
            print_usage();
            ExitCode::FAILURE
        }
    }
}
