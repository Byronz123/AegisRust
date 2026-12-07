//! Server configuration file (TOML). Unknown keys are rejected.

use std::path::PathBuf;

use aegis_notify::NotifyConfig;
use core_guardrails::PolicyConfig;
use serde::Deserialize;

/// Whole config file.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    /// Safety policy.
    #[serde(default)]
    pub policy: PolicyConfig,
    /// Directory the log scanner may read from. Unset disables the tool.
    #[serde(default)]
    pub log_dir: Option<PathBuf>,
    /// Roots FIM may hash. Empty disables FIM.
    #[serde(default)]
    pub fim_allowed_roots: Vec<PathBuf>,
    /// Hash-chained audit and memory journal. Unset = memory only (nothing
    /// is learned across restarts, consumed tokens are forgotten).
    #[serde(default)]
    pub journal_path: Option<PathBuf>,
    /// Directory where `aegis-approve --request-id` drops approval tokens.
    /// Unset disables `guardrails_check_approval`.
    #[serde(default)]
    pub approval_inbox_dir: Option<PathBuf>,
    /// Human notifications (Telegram, Slack, webhook). Empty = disabled.
    #[serde(default)]
    pub notify: NotifyConfig,
}

impl AppConfig {
    /// Parse a TOML document.
    pub fn from_toml_str(s: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(s)?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_rejects_unknown() {
        let c = AppConfig::from_toml_str(
            "log_dir = \"/var/log/nginx\"\n[policy]\nmax_actions_per_minute = 3",
        )
        .unwrap();
        assert_eq!(c.policy.max_actions_per_minute, 3);
        assert!(AppConfig::from_toml_str("logdir = \"x\"").is_err());
        assert!(AppConfig::from_toml_str("[policy]\ndry_runn = true").is_err());
        assert!(AppConfig::from_toml_str("").unwrap().policy.dry_run);
        let n = AppConfig::from_toml_str(
            "approval_inbox_dir = \"/run/aegis/inbox\"\n[notify.telegram]\nchat_id = \"42\"",
        )
        .unwrap();
        assert_eq!(n.notify.telegram.unwrap().chat_id, "42");
        assert!(
            AppConfig::from_toml_str("[notify.telegram]\nchat_id = \"1\"\nbot_token = \"x\"")
                .is_err()
        );
    }
}
