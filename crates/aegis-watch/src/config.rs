//! Watcher configuration (TOML). Unknown keys are rejected and every limit
//! is checked at start, so a typo fails loudly instead of silently watching
//! nothing.

use std::path::PathBuf;

use aegis_notify::{Level, NotifyConfig};
use anyhow::{Result, bail};
use serde::Deserialize;
use skill_app_api::Severity;

/// Whole config file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchConfig {
    /// Hash-chained journal of alerts and agent runs. Must NOT be the MCP
    /// server's journal file: two writers would break the chain.
    #[serde(default)]
    pub journal_path: Option<PathBuf>,
    /// Seconds between polls.
    #[serde(default = "default_poll")]
    pub poll_interval_secs: u64,
    /// The same alert key (IP, pid) is reported at most once per cooldown.
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: u64,
    /// Web/API access logs.
    #[serde(default)]
    pub logs: LogsConfig,
    /// PostgreSQL session watch (needs DATABASE_URL).
    #[serde(default)]
    pub database: DbWatchConfig,
    /// Suspicious process watch.
    #[serde(default)]
    pub processes: ProcWatchConfig,
    /// Agent to trigger. Unset = notify humans only.
    #[serde(default)]
    pub agent: Option<AgentConfig>,
    /// Periodic external anchoring of hash-chained journals.
    #[serde(default)]
    pub anchor: Option<AnchorConfig>,
    /// Human notifications.
    #[serde(default)]
    pub notify: NotifyConfig,
}

/// `[logs]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogsConfig {
    /// Absolute paths of JSON-lines or combined-format access logs.
    #[serde(default)]
    pub files: Vec<PathBuf>,
    /// Read existing content at start (default: start at the end).
    #[serde(default)]
    pub from_start: bool,
    /// Findings from one IP inside `window_secs` that raise an alert.
    #[serde(default = "default_min_findings")]
    pub min_findings: u32,
    /// Correlation window.
    #[serde(default = "default_window")]
    pub window_secs: u64,
    /// Findings below this severity are ignored.
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
}

impl Default for LogsConfig {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            from_start: false,
            min_findings: default_min_findings(),
            window_secs: default_window(),
            min_severity: default_min_severity(),
        }
    }
}

/// `[database]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbWatchConfig {
    /// Watch active PostgreSQL sessions.
    #[serde(default)]
    pub enabled: bool,
    /// Only look at statements running at least this long.
    #[serde(default = "default_db_min_ms")]
    pub min_duration_ms: u64,
    /// `assess_query` score (0..=10) that raises an alert.
    #[serde(default = "default_db_score")]
    pub score_threshold: u8,
}

impl Default for DbWatchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_duration_ms: default_db_min_ms(),
            score_threshold: default_db_score(),
        }
    }
}

/// `[processes]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcWatchConfig {
    /// Scan for reverse shells, deleted binaries and binaries in temp dirs.
    #[serde(default)]
    pub enabled: bool,
    /// procfs root (tests point it elsewhere).
    #[serde(default = "default_proc_root")]
    pub proc_root: PathBuf,
}

impl Default for ProcWatchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            proc_root: default_proc_root(),
        }
    }
}

/// `[agent]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// argv of the agent CLI. The element `{prompt}` (or any element
    /// containing it) receives the prompt; without it the prompt goes to
    /// stdin. Never run through a shell. `command[0]` must be absolute.
    pub command: Vec<String>,
    /// Kill the agent after this long.
    #[serde(default = "default_agent_timeout")]
    pub timeout_secs: u64,
    /// Hard cap on agent runs per rolling hour.
    #[serde(default = "default_max_runs")]
    pub max_runs_per_hour: u32,
    /// Alerts below this level only notify humans.
    #[serde(default = "default_min_level")]
    pub min_level: Level,
    /// Alerts arriving within this window share one agent run.
    #[serde(default = "default_batch_window")]
    pub batch_window_secs: u64,
    /// Extra environment variables removed from the agent's environment.
    /// AEGIS_HITL_SECRET, AEGIS_CONFIRM_LIVE, DATABASE_URL and the notify
    /// secrets are always removed.
    #[serde(default)]
    pub scrub_env: Vec<String>,
}

/// `[anchor]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorConfig {
    /// Absolute paths of journals to verify and anchor (the MCP server's
    /// `journal_path`, this watcher's own journal). Read only.
    pub journals: Vec<PathBuf>,
    /// Seconds between anchors. The first one is sent at start.
    #[serde(default = "default_anchor_interval")]
    pub interval_secs: u64,
}

fn default_anchor_interval() -> u64 {
    86_400
}

fn default_poll() -> u64 {
    5
}
fn default_cooldown() -> u64 {
    900
}
fn default_min_findings() -> u32 {
    5
}
fn default_window() -> u64 {
    60
}
fn default_min_severity() -> Severity {
    Severity::Medium
}
fn default_db_min_ms() -> u64 {
    5_000
}
fn default_db_score() -> u8 {
    4
}
fn default_proc_root() -> PathBuf {
    PathBuf::from("/proc")
}
fn default_agent_timeout() -> u64 {
    600
}
fn default_max_runs() -> u32 {
    6
}
fn default_min_level() -> Level {
    Level::Warning
}
fn default_batch_window() -> u64 {
    5
}

impl WatchConfig {
    /// Parse and validate.
    pub fn from_toml_str(s: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(s)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if !(1..=3600).contains(&self.poll_interval_secs) {
            bail!("poll_interval_secs must be 1..=3600");
        }
        if self.cooldown_secs < self.poll_interval_secs {
            bail!("cooldown_secs must be >= poll_interval_secs");
        }
        if self.logs.files.len() > 64 {
            bail!("at most 64 log files");
        }
        if let Some(p) = self.logs.files.iter().find(|p| !p.is_absolute()) {
            bail!("log file path must be absolute: {}", p.display());
        }
        if self.logs.min_findings == 0 || self.logs.window_secs == 0 {
            bail!("logs.min_findings and logs.window_secs must be >= 1");
        }
        if self.database.score_threshold == 0 || self.database.score_threshold > 10 {
            bail!("database.score_threshold must be 1..=10");
        }
        if self.logs.files.is_empty()
            && !self.database.enabled
            && !self.processes.enabled
            && self.anchor.is_none()
        {
            bail!(
                "nothing to watch: set logs.files, database.enabled, processes.enabled or [anchor]"
            );
        }
        if let Some(a) = &self.anchor {
            if a.journals.is_empty() || a.journals.len() > 8 {
                bail!("anchor.journals must list 1..=8 files");
            }
            if let Some(p) = a.journals.iter().find(|p| !p.is_absolute()) {
                bail!("anchor journal path must be absolute: {}", p.display());
            }
            if !(300..=604_800).contains(&a.interval_secs) {
                bail!("anchor.interval_secs must be 300..=604800");
            }
        }
        if let Some(a) = &self.agent {
            match a.command.first() {
                None => bail!("agent.command is empty"),
                Some(c) if !std::path::Path::new(c).is_absolute() => {
                    bail!("agent.command[0] must be an absolute path (no PATH lookup)")
                }
                Some(_) => {}
            }
            if !(10..=3600).contains(&a.timeout_secs) {
                bail!("agent.timeout_secs must be 10..=3600");
            }
            if !(1..=60).contains(&a.max_runs_per_hour) {
                bail!("agent.max_runs_per_hour must be 1..=60");
            }
            if a.batch_window_secs > 300 {
                bail!("agent.batch_window_secs must be <= 300");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let c =
            WatchConfig::from_toml_str("[logs]\nfiles = [\"/var/log/nginx/access.log\"]").unwrap();
        assert_eq!(c.poll_interval_secs, 5);
        assert_eq!(c.logs.min_findings, 5);
        assert!(c.agent.is_none());
        // Nothing to watch.
        assert!(WatchConfig::from_toml_str("").is_err());
        // Unknown keys.
        assert!(WatchConfig::from_toml_str("[logs]\nfile = [\"/x\"]").is_err());
        assert!(
            WatchConfig::from_toml_str("pol_interval_secs = 3\n[processes]\nenabled = true")
                .is_err()
        );
        // Relative paths.
        assert!(WatchConfig::from_toml_str("[logs]\nfiles = [\"access.log\"]").is_err());
        assert!(
            WatchConfig::from_toml_str(
                "[processes]\nenabled = true\n[agent]\ncommand = [\"claude\", \"-p\", \"{prompt}\"]"
            )
            .is_err()
        );
        assert!(
            WatchConfig::from_toml_str(
                "[processes]\nenabled = true\n[agent]\ncommand = [\"/usr/bin/agent\"]\nmax_runs_per_hour = 0"
            )
            .is_err()
        );
        let ok = WatchConfig::from_toml_str(
            "[processes]\nenabled = true\n[agent]\ncommand = [\"/usr/bin/agent\", \"{prompt}\"]\nmin_level = \"critical\"",
        )
        .unwrap();
        assert_eq!(ok.agent.unwrap().min_level, Level::Critical);
    }
}
