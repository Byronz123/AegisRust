//! Human-in-the-loop approval tokens.
//!
//! Format: `v1.<expiry_unix>.<nonce_hex>.<hmac_hex>`.
//! The MAC covers action, target, expiry and nonce, so a token cannot be
//! reused for another action or target, cannot be extended, and is single use.

use std::collections::HashMap;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::config::Secret;
use crate::error::GuardrailError;

type HmacSha256 = Hmac<Sha256>;

const VERSION: &str = "v1";

fn mac_for(
    secret: &Secret,
    action: &str,
    target: &str,
    expiry: u64,
    nonce: &str,
) -> Result<HmacSha256, GuardrailError> {
    let mut mac = HmacSha256::new_from_slice(secret.expose())
        .map_err(|_| GuardrailError::Config("invalid hmac key".into()))?;
    mac.update(b"aegis-hitl-v1\0");
    mac.update(action.as_bytes());
    mac.update(b"\0");
    mac.update(target.as_bytes());
    mac.update(b"\0");
    mac.update(expiry.to_string().as_bytes());
    mac.update(b"\0");
    mac.update(nonce.as_bytes());
    Ok(mac)
}

/// Issue a token valid until `now + valid_for_secs`.
pub(crate) fn issue(
    secret: &Secret,
    action: &str,
    target: &str,
    now: u64,
    valid_for_secs: u64,
) -> Result<String, GuardrailError> {
    let expiry = now.saturating_add(valid_for_secs);
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let tag = hex::encode(
        mac_for(secret, action, target, expiry, &nonce)?
            .finalize()
            .into_bytes(),
    );
    Ok(format!("{VERSION}.{expiry}.{nonce}.{tag}"))
}

/// Verifies tokens and remembers used nonces.
#[derive(Debug, Default)]
pub(crate) struct TokenLedger {
    used: HashMap<String, u64>,
}

impl TokenLedger {
    pub(crate) fn verify_and_consume(
        &mut self,
        secret: &Secret,
        action: &str,
        target: &str,
        token: &str,
        now: u64,
        max_age: u64,
    ) -> Result<(String, u64), GuardrailError> {
        let parts: Vec<&str> = token.trim().split('.').collect();
        let [version, expiry_s, nonce, tag_hex] = parts.as_slice() else {
            return Err(GuardrailError::InvalidHitlToken("malformed"));
        };
        if *version != VERSION {
            return Err(GuardrailError::InvalidHitlToken("unknown version"));
        }
        let expiry: u64 = expiry_s
            .parse()
            .map_err(|_| GuardrailError::InvalidHitlToken("malformed expiry"))?;
        if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GuardrailError::InvalidHitlToken("malformed nonce"));
        }
        let tag = hex::decode(tag_hex)
            .map_err(|_| GuardrailError::InvalidHitlToken("malformed signature"))?;

        // Signature first, so timing and error text reveal nothing about
        // other fields of a forged token.
        mac_for(secret, action, target, expiry, nonce)?
            .verify_slice(&tag)
            .map_err(|_| GuardrailError::InvalidHitlToken("signature mismatch"))?;

        if now > expiry {
            return Err(GuardrailError::InvalidHitlToken("expired"));
        }
        if expiry.saturating_sub(now) > max_age {
            return Err(GuardrailError::InvalidHitlToken("validity too long"));
        }

        self.used.retain(|_, exp| *exp >= now);
        if self.used.contains_key(*nonce) {
            return Err(GuardrailError::HitlTokenReplayed);
        }
        self.used.insert((*nonce).to_owned(), expiry);
        Ok(((*nonce).to_owned(), expiry))
    }

    /// Re-load a nonce consumed before a restart, so it cannot be replayed.
    pub(crate) fn remember(&mut self, nonce: String, expiry: u64) {
        self.used.insert(nonce, expiry);
    }
}
