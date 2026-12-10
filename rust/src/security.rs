#![forbid(unsafe_code)]

//! Fail-closed security boundary validators matching Python `hidingface.security`.

use std::path::Path;
use thiserror::Error;

const PICKLE_PREFIXES: &[[u8; 2]] = &[
    [0x80, 0x02],
    [0x80, 0x03],
    [0x80, 0x04],
    [0x80, 0x05],
];

const BLOCKED_METADATA_HOSTS: &[&str] = &[
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
];

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("{0}")]
    Rejected(String),
}

pub fn validate_schema_version(schema_version: &str) -> Result<String, SecurityError> {
    let cleaned = schema_version.trim();
    let parts: Vec<&str> = cleaned.split('.').collect();
    if parts.is_empty() || parts.len() > 2 || parts[0].is_empty() || !parts[0].chars().all(|c| c.is_ascii_digit()) {
        return Err(SecurityError::Rejected(format!("Malformed schema_version '{schema_version}'.")));
    }
    let major: u32 = parts[0]
        .parse()
        .map_err(|_| SecurityError::Rejected(format!("Malformed schema_version '{schema_version}'.")))?;
    if major != crate::SUPPORTED_SCHEMA_MAJOR {
        return Err(SecurityError::Rejected(format!(
            "Unsupported schema_version '{schema_version}': supported major version is {}.",
            crate::SUPPORTED_SCHEMA_MAJOR
        )));
    }
    if parts.len() == 2 && (parts[1].is_empty() || !parts[1].chars().all(|c| c.is_ascii_digit())) {
        return Err(SecurityError::Rejected(format!("Malformed schema_version '{schema_version}'.")));
    }
    Ok(cleaned.to_string())
}

pub fn validate_model_id(model_id: &str) -> Result<String, SecurityError> {
    let cleaned = model_id.trim();
    if cleaned.is_empty() || cleaned.contains("..") {
        return Err(SecurityError::Rejected(format!("Model identifier rejected: '{model_id}'.")));
    }
    let segs: Vec<&str> = cleaned.split('/').collect();
    if segs.len() > 2 {
        return Err(SecurityError::Rejected(format!("Model identifier rejected: '{model_id}'.")));
    }
    for seg in segs {
        if seg.is_empty() || seg.len() > 64 {
            return Err(SecurityError::Rejected(format!("Model identifier rejected: '{model_id}'.")));
        }
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return Err(SecurityError::Rejected(format!("Model identifier rejected: '{model_id}'.")));
        };
        if !first.is_ascii_alphanumeric() {
            return Err(SecurityError::Rejected(format!("Model identifier rejected: '{model_id}'.")));
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            return Err(SecurityError::Rejected(format!("Model identifier rejected: '{model_id}'.")));
        }
    }
    Ok(cleaned.to_string())
}

pub fn validate_digest_hex(digest: &str) -> Result<String, SecurityError> {
    let cleaned = digest.trim().to_ascii_lowercase();
    if !(cleaned.len() == 64 || cleaned.len() == 128)
        || !cleaned.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    {
        return Err(SecurityError::Rejected(
            "Digest rejected: expected 64 (256-bit) or 128 (512-bit) lowercase hex characters.".into(),
        ));
    }
    Ok(cleaned)
}

pub fn sanitize_relative_path(raw: &str) -> Result<String, SecurityError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(SecurityError::Rejected(format!(
            "Manifest path rejected: '{raw}' is absolute or contains forbidden characters."
        )));
    }
    let parts: Vec<&str> = raw.split('/').collect();
    if parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
        return Err(SecurityError::Rejected(format!(
            "Manifest path rejected: path traversal component in '{raw}'."
        )));
    }
    Ok(parts.join("/"))
}

pub fn validate_peer_url(url: &str) -> Result<String, SecurityError> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| SecurityError::Rejected(format!("Peer URL rejected: missing scheme in '{url}'.")))?;
    if !matches!(scheme, "http" | "https") {
        return Err(SecurityError::Rejected(format!(
            "Peer URL rejected: scheme '{scheme}' must be http or https."
        )));
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(SecurityError::Rejected(
            "Peer URL rejected: query strings and fragments are forbidden on peer base URLs.".into(),
        ));
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(SecurityError::Rejected(
            "Peer URL rejected: missing host or embedded credentials.".into(),
        ));
    }
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
            .to_ascii_lowercase()
    } else {
        authority.split(':').next().unwrap_or("").to_ascii_lowercase()
    };
    let is_numeric_obfuscated = !host.is_empty()
        && (host.chars().all(|c| c.is_ascii_digit())
            || (host.starts_with("0x") && host[2..].chars().all(|c| c.is_ascii_hexdigit())));
    let is_ip_link_local = host
        .parse::<std::net::IpAddr>()
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                let segs = v6.segments();
                let is_fe80 = (segs[0] & 0xffc0) == 0xfe80;
                let mapped_bad = v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_link_local() || v4.is_unspecified())
                    .unwrap_or(false);
                is_fe80 || v6.is_unspecified() || mapped_bad
            }
        })
        .unwrap_or(false);
    if host.is_empty()
        || BLOCKED_METADATA_HOSTS.contains(&host.as_str())
        || host.starts_with("169.254.")
        || is_numeric_obfuscated
        || is_ip_link_local
    {
        return Err(SecurityError::Rejected(format!(
            "Peer URL rejected: link-local or obfuscated metadata host '{host}' is forbidden (SSRF guard)."
        )));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

pub fn has_pickle_magic(head: &[u8]) -> bool {
    head.len() >= 2 && PICKLE_PREFIXES.iter().any(|m| head.starts_with(m))
}

pub fn inspect_file_header_safety(path: &Path) -> Result<(), SecurityError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| SecurityError::Rejected(format!("Cannot inspect file: {e}")))?;
    if meta.file_type().is_symlink() {
        return Err(SecurityError::Rejected("Symlink weight files are rejected.".into()));
    }
    let bytes = std::fs::read(path)
        .map_err(|e| SecurityError::Rejected(format!("Cannot read file: {e}")))?;
    let head = &bytes[..bytes.len().min(64)];
    if has_pickle_magic(head) {
        return Err(SecurityError::Rejected(
            "File starts with a Python pickle header (arbitrary code execution risk).".into(),
        ));
    }
    Ok(())
}
