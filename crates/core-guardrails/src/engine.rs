//! Deterministic policy engine. The LLM never decides safety: this does.

use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::clock::{Clock, SystemClock};
use crate::config::PolicyConfig;
use crate::error::GuardrailError;
use crate::hitl::{self, TokenLedger};
use crate::journal::{Journal, JournalEntry};

/// Impact class of an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// Only reads data. Never changes state.
    ReadOnly,
    /// Reversible, narrow (block one IP with TTL, cancel one query).
    Low,
    /// Reversible but wider (rate limit a route, revoke a user's sessions).
    Medium,
    /// Disruptive (terminate session, read-only role, quarantine, subnet block).
    High,
}

/// One requested action, as seen by the engine.
#[derive(Debug, Clone, Copy)]
pub struct ActionRequest<'a> {
    /// Stable tool name, e.g. `edge_block_ip_temporary`.
    pub action: &'a str,
    /// Canonical target string. The approval token is bound to it.
    pub target: &'a str,
    /// Risk class.
    pub risk: RiskTier,
    /// Requested TTL. Clamped into the configured range.
    pub ttl_secs: u64,
    /// Human approval token, if any.
    pub approval_token: Option<&'a str>,
}

/// Outcome of a successful evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum Decision {
    /// Simulate only. Nothing may touch real infrastructure.
    DryRun {
        /// TTL after clamping.
        ttl_secs: u64,
        /// A live run would need a human token.
        requires_hitl: bool,
    },
    /// Safe to execute for real.
    Execute {
        /// TTL after clamping (0 for read only).
        ttl_secs: u64,
    },
}

impl Decision {
    /// True when the caller may change real state.
    #[must_use]
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Execute { .. })
    }
}

#[derive(Debug)]
struct State {
    window: VecDeque<u64>,
    ledger: TokenLedger,
}

/// Shared, cheap to clone policy engine.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    config: Arc<PolicyConfig>,
    clock: Arc<dyn Clock>,
    immutable_cidrs: Arc<Vec<IpNet>>,
    protected_ids: Arc<HashSet<String>>,
    state: Arc<Mutex<State>>,
    journal: Arc<Journal>,
}

/// Identities that no AI decision may touch, regardless of configuration.
const IMMUTABLE_IDENTITIES: &[&str] = &[
    "root",
    "postgres",
    "replicator",
    "replication",
    "rdsadmin",
    "cloudsqladmin",
    "systemd",
    "kubelet",
    "kube-system",
    "kube-public",
];

const IMMUTABLE_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "::1/128",
    "0.0.0.0/8",
    "169.254.0.0/16",
    "fe80::/10",
    "224.0.0.0/4",
    "ff00::/8",
    "255.255.255.255/32",
];

const PRIVATE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
];

fn parse_nets(list: &[&str]) -> Result<Vec<IpNet>, GuardrailError> {
    list.iter()
        .map(|s| {
            s.parse::<IpNet>()
                .map_err(|e| GuardrailError::Config(format!("bad builtin cidr {s}: {e}")))
        })
        .collect()
}

/// Canonical form used for every identity comparison.
fn normalize_identity(raw: &str) -> String {
    raw.nfkc().collect::<String>().trim().to_lowercase()
}

impl PolicyEngine {
    /// Build with the wall clock.
    pub fn new(config: PolicyConfig) -> Result<Self, GuardrailError> {
        Self::with_clock(config, Arc::new(SystemClock))
    }

    /// Build with an explicit clock (tests).
    pub fn with_clock(config: PolicyConfig, clock: Arc<dyn Clock>) -> Result<Self, GuardrailError> {
        config.validate()?;
        let mut nets = parse_nets(IMMUTABLE_CIDRS)?;
        if config.protect_private_ranges {
            nets.extend(parse_nets(PRIVATE_CIDRS)?);
        }
        nets.extend(config.protected_cidrs.iter().copied());

        let mut ids: HashSet<String> = IMMUTABLE_IDENTITIES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        ids.extend(
            config
                .protected_identities
                .iter()
                .map(|s| normalize_identity(s)),
        );

        Ok(Self {
            config: Arc::new(config),
            journal: Arc::new(Journal::in_memory(clock.clone())),
            clock,
            immutable_cidrs: Arc::new(nets),
            protected_ids: Arc::new(ids),
            state: Arc::new(Mutex::new(State {
                window: VecDeque::new(),
                ledger: TokenLedger::default(),
            })),
        })
    }

    /// Attach a journal. `past` are the entries already in it: consumed
    /// approval tokens are re-loaded so a restart cannot re-enable a replay.
    #[must_use]
    pub fn with_journal(mut self, journal: Arc<Journal>, past: &[JournalEntry]) -> Self {
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            for e in past.iter().filter(|e| e.kind == "hitl_consumed") {
                if let (Some(n), Some(x)) = (e.data["nonce"].as_str(), e.data["expiry"].as_u64()) {
                    st.ledger.remember(n.to_owned(), x);
                }
            }
        }
        self.journal = journal;
        self
    }

    /// The journal every decision is written to.
    #[must_use]
    pub fn journal(&self) -> &Arc<Journal> {
        &self.journal
    }

    /// Clock used by the engine.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Verify and consume a human token outside the normal action flow
    /// (used for knowledge changes such as recording a false positive,
    /// which must be human-only even in dry-run).
    pub fn verify_human_approval(
        &self,
        action: &str,
        target: &str,
        token: &str,
    ) -> Result<(), GuardrailError> {
        validate_field("action", action)?;
        validate_field("target", target)?;
        let secret = self
            .config
            .hitl_secret
            .as_ref()
            .ok_or_else(|| GuardrailError::Config("hitl_secret is not configured".into()))?;
        let (nonce, expiry) = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.ledger.verify_and_consume(
                secret,
                action,
                target,
                token,
                self.clock.now_unix(),
                self.config.hitl_token_max_age_secs,
            )?
        };
        self.journal
            .append("hitl_consumed", serde_json::json!({"nonce": nonce, "expiry": expiry, "action": action, "target": target}))
            .map(|_| ())
    }

    /// Read access to the active configuration.
    #[must_use]
    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// True when nothing real will be changed.
    #[must_use]
    pub fn is_dry_run(&self) -> bool {
        self.config.dry_run
    }

    /// Refuse protected addresses. IPv4-mapped IPv6 is unwrapped first so
    /// `::ffff:127.0.0.1` cannot bypass the loopback rule.
    pub fn check_ip_allowed(&self, ip: IpAddr) -> Result<(), GuardrailError> {
        let canon = ip.to_canonical();
        if canon.is_unspecified() || canon.is_loopback() || canon.is_multicast() {
            return Err(protected(
                ip.to_string(),
                "loopback, unspecified or multicast",
            ));
        }
        if let Some(net) = self.immutable_cidrs.iter().find(|n| n.contains(&canon)) {
            return Err(protected(
                ip.to_string(),
                format!("inside protected range {net}"),
            ));
        }
        Ok(())
    }

    /// Refuse any subnet that overlaps a protected range, either way round.
    pub fn check_cidr_allowed(&self, cidr: IpNet) -> Result<(), GuardrailError> {
        let net = cidr.trunc();
        for p in self.immutable_cidrs.iter() {
            if net.contains(&p.network()) || p.contains(&net.network()) {
                return Err(protected(
                    cidr.to_string(),
                    format!("overlaps protected range {p}"),
                ));
            }
        }
        Ok(())
    }

    /// Refuse critical DB roles, OS users and namespaces.
    pub fn check_identity_allowed(&self, identity: &str) -> Result<(), GuardrailError> {
        let id = normalize_identity(identity);
        if id.is_empty() {
            return Err(GuardrailError::InvalidRequest("empty identity".into()));
        }
        if id.starts_with("pg_") || self.protected_ids.contains(&id) {
            return Err(protected(identity.to_owned(), "critical identity"));
        }
        Ok(())
    }

    /// Operator side: mint a token bound to one action and target.
    pub fn issue_approval_token(
        &self,
        action: &str,
        target: &str,
        valid_for_secs: u64,
    ) -> Result<String, GuardrailError> {
        validate_field("action", action)?;
        validate_field("target", target)?;
        let secret = self
            .config
            .hitl_secret
            .as_ref()
            .ok_or_else(|| GuardrailError::Config("hitl_secret is not configured".into()))?;
        let life = valid_for_secs.clamp(1, self.config.hitl_token_max_age_secs);
        hitl::issue(secret, action, target, self.clock.now_unix(), life)
    }

    /// The single gate every skill must pass before doing anything.
    ///
    /// Order: validate, circuit breaker, dry run, human approval.
    ///
    /// Every non read-only request is written to the journal. A live action
    /// whose record cannot be written is refused (no unaudited changes).
    pub fn evaluate(&self, req: &ActionRequest<'_>) -> Result<Decision, GuardrailError> {
        let mut consumed = None;
        let out = self.evaluate_inner(req, &mut consumed);
        if req.risk == RiskTier::ReadOnly {
            return out;
        }
        if let Some((nonce, expiry)) = consumed {
            self.journal.append(
                "hitl_consumed",
                serde_json::json!({"nonce": nonce, "expiry": expiry, "action": req.action, "target": req.target}),
            )?;
        }
        let (result, detail) = match &out {
            Ok(Decision::DryRun { ttl_secs, .. }) => ("dry_run", format!("ttl={ttl_secs}")),
            Ok(Decision::Execute { ttl_secs }) => ("execute", format!("ttl={ttl_secs}")),
            Err(e) => ("denied", e.to_string()),
        };
        let rec = self.journal.append(
            "decision",
            serde_json::json!({"action": req.action, "target": req.target, "risk": req.risk, "result": result, "detail": detail}),
        );
        match (out, rec) {
            (Ok(Decision::Execute { .. }), Err(e)) => Err(e),
            (out, Err(e)) => {
                tracing::error!(error = %e, "journal_write_failed");
                out
            }
            (out, Ok(_)) => out,
        }
    }

    fn evaluate_inner(
        &self,
        req: &ActionRequest<'_>,
        consumed: &mut Option<(String, u64)>,
    ) -> Result<Decision, GuardrailError> {
        validate_field("action", req.action)?;
        validate_field("target", req.target)?;

        if req.risk == RiskTier::ReadOnly {
            return Ok(Decision::Execute { ttl_secs: 0 });
        }

        let ttl_secs = req
            .ttl_secs
            .clamp(self.config.min_ttl_secs, self.config.max_ttl_secs);
        let now = self.clock.now_unix();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        // 1. Circuit breaker (counts every mutating request, even simulated).
        while state
            .window
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= 60)
        {
            state.window.pop_front();
        }
        if state.window.len() >= self.config.max_actions_per_minute {
            tracing::warn!(
                action = req.action,
                target = req.target,
                "guardrail_circuit_breaker"
            );
            return Err(GuardrailError::CircuitBreakerTripped {
                limit: self.config.max_actions_per_minute,
            });
        }
        state.window.push_back(now);

        // 2. Dry run: simulate, never execute.
        if self.config.dry_run {
            tracing::info!(
                action = req.action,
                target = req.target,
                ttl_secs,
                "guardrail_dry_run"
            );
            return Ok(Decision::DryRun {
                ttl_secs,
                requires_hitl: req.risk == RiskTier::High,
            });
        }

        // 3. Human approval for high risk, bound to action + target.
        if req.risk == RiskTier::High {
            let token = req
                .approval_token
                .ok_or_else(|| GuardrailError::HitlApprovalRequired {
                    action: req.action.to_owned(),
                })?;
            let secret =
                self.config.hitl_secret.as_ref().ok_or_else(|| {
                    GuardrailError::Config("hitl_secret is not configured".into())
                })?;
            *consumed = Some(state.ledger.verify_and_consume(
                secret,
                req.action,
                req.target,
                token,
                now,
                self.config.hitl_token_max_age_secs,
            )?);
        }

        tracing::warn!(
            action = req.action,
            target = req.target,
            ttl_secs,
            "guardrail_live_approved"
        );
        Ok(Decision::Execute { ttl_secs })
    }
}

fn protected(target: String, reason: impl Into<String>) -> GuardrailError {
    GuardrailError::ProtectedTarget {
        target,
        reason: reason.into(),
    }
}

fn validate_field(name: &str, value: &str) -> Result<(), GuardrailError> {
    if value.is_empty() || value.len() > 256 {
        return Err(GuardrailError::InvalidRequest(format!(
            "{name} must be 1..=256 bytes"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(GuardrailError::InvalidRequest(format!(
            "{name} contains control characters"
        )));
    }
    Ok(())
}
