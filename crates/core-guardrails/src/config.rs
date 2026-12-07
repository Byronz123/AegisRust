//! Policy configuration (TOML). Unknown keys are rejected so typos never
//! silently weaken a safety setting.

use std::fmt;

use ipnet::IpNet;
use serde::Deserialize;

use crate::error::GuardrailError;

/// Minimum HMAC secret length in bytes.
pub const MIN_SECRET_LEN: usize = 32;

/// Secret string whose `Debug` output never reveals the value.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// Wrap a secret.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub(crate) fn expose(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Safety configuration. Defaults are the safest values.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// When true nothing mutating is executed. Default true.
    #[serde(default = "yes")]
    pub dry_run: bool,
    /// Blast radius cap: mutating requests per 60 seconds.
    #[serde(default = "default_max_actions")]
    pub max_actions_per_minute: usize,
    /// Smallest allowed TTL for any temporary measure.
    #[serde(default = "default_min_ttl")]
    pub min_ttl_secs: u64,
    /// Largest allowed TTL for any temporary measure.
    #[serde(default = "default_max_ttl")]
    pub max_ttl_secs: u64,
    /// Longest validity a human approval token may have.
    #[serde(default = "default_token_age")]
    pub hitl_token_max_age_secs: u64,
    /// Protect RFC1918, CGNAT and ULA ranges from blocking. Default true.
    #[serde(default = "yes")]
    pub protect_private_ranges: bool,
    /// Extra CIDRs that must never be blocked (office, VPN, monitoring).
    #[serde(default)]
    pub protected_cidrs: Vec<IpNet>,
    /// Extra identities (DB roles, OS users, namespaces) never to touch.
    #[serde(default)]
    pub protected_identities: Vec<String>,
    /// HMAC secret for approval tokens (>= 32 bytes). Prefer env injection.
    #[serde(default)]
    pub hitl_secret: Option<Secret>,
}

fn yes() -> bool {
    true
}
fn default_max_actions() -> usize {
    5
}
fn default_min_ttl() -> u64 {
    60
}
fn default_max_ttl() -> u64 {
    3600
}
fn default_token_age() -> u64 {
    900
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            dry_run: true,
            max_actions_per_minute: default_max_actions(),
            min_ttl_secs: default_min_ttl(),
            max_ttl_secs: default_max_ttl(),
            hitl_token_max_age_secs: default_token_age(),
            protect_private_ranges: true,
            protected_cidrs: Vec::new(),
            protected_identities: Vec::new(),
            hitl_secret: None,
        }
    }
}

impl PolicyConfig {
    /// Parse and validate a TOML document.
    pub fn from_toml_str(content: &str) -> Result<Self, GuardrailError> {
        let cfg: Self =
            toml::from_str(content).map_err(|e| GuardrailError::Config(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Check invariants. Called by the engine constructor as well.
    pub fn validate(&self) -> Result<(), GuardrailError> {
        if self.max_actions_per_minute == 0 {
            return Err(GuardrailError::Config(
                "max_actions_per_minute must be > 0".into(),
            ));
        }
        if self.min_ttl_secs == 0 || self.min_ttl_secs > self.max_ttl_secs {
            return Err(GuardrailError::Config(
                "need 0 < min_ttl_secs <= max_ttl_secs".into(),
            ));
        }
        if self.hitl_token_max_age_secs == 0 {
            return Err(GuardrailError::Config(
                "hitl_token_max_age_secs must be > 0".into(),
            ));
        }
        if let Some(secret) = &self.hitl_secret
            && secret.expose().len() < MIN_SECRET_LEN
        {
            return Err(GuardrailError::Config(format!(
                "hitl_secret must be at least {MIN_SECRET_LEN} bytes"
            )));
        }
        Ok(())
    }
}
