#![forbid(unsafe_code)]

//! Non-custodial EVM HTTP 402 payment URI and address validators
//! (compatible with Rainbow Wallet, MetaMask, Rabby, and Coinbase Wallet).

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PaymentError {
    #[error("{0}")]
    Invalid(String),
}

pub fn default_usdc_contract(chain_id: u64) -> Option<&'static str> {
    match chain_id {
        1 => Some("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
        8453 => Some("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        42161 => Some("0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),
        10 => Some("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"),
        137 => Some("0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"),
        _ => None,
    }
}

pub fn validate_evm_address(address: &str) -> Result<String, PaymentError> {
    let cleaned = address.trim();
    if cleaned.len() != 42
        || !cleaned.starts_with("0x")
        || !cleaned[2..].chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(PaymentError::Invalid(format!(
            "EVM address rejected: '{address}' must be 0x followed by 40 hex characters."
        )));
    }
    Ok(cleaned.to_string())
}

pub fn build_eip681_uri(
    recipient_address: &str,
    asset: &str,
    chain_id: u64,
    amount_atomic: u128,
    token_contract: Option<&str>,
) -> Result<String, PaymentError> {
    let recipient = validate_evm_address(recipient_address)?;
    let asset_up = asset.trim().to_ascii_uppercase();
    if asset_up == "ETH" {
        return Ok(format!("ethereum:{recipient}@{chain_id}?value={amount_atomic}"));
    }
    let resolved = token_contract
        .filter(|s| !s.trim().is_empty())
        .or_else(|| default_usdc_contract(chain_id));
    if let Some(contract) = resolved {
        let valid_contract = validate_evm_address(contract)?;
        Ok(format!(
            "ethereum:{valid_contract}@{chain_id}/transfer?address={recipient}&uint256={amount_atomic}"
        ))
    } else {
        Ok(format!("ethereum:{recipient}@{chain_id}?value={amount_atomic}"))
    }
}
