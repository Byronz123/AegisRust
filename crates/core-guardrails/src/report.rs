//! Types shared by every skill crate.

use serde::Serialize;
use thiserror::Error;

use crate::error::GuardrailError;

/// What actually happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    /// Simulated only. Nothing was changed.
    DryRunSimulated,
    /// Real change applied.
    Executed,
    /// Nothing to do (already in desired state, pid gone).
    NoOp,
}

/// Uniform result every mutating tool returns to the agent.
#[derive(Debug, Clone, Serialize)]
pub struct ActionReport {
    /// Outcome.
    pub status: ActionStatus,
    /// Defence layer: `network-edge`, `app-api`, `database`, `host-container`.
    pub layer: &'static str,
    /// Tool name.
    pub action: &'static str,
    /// Canonical target.
    pub target: String,
    /// TTL after policy clamping, when relevant.
    pub ttl_secs: Option<u64>,
    /// What was (or would be) done, plain text.
    pub detail: String,
}

/// Error shared by all skills.
#[derive(Debug, Error)]
pub enum SkillError {
    /// Refused by the policy kernel.
    #[error(transparent)]
    Guardrail(#[from] GuardrailError),
    /// Caller input failed validation.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// The backend (nft, database, docker, ...) failed.
    #[error("backend error: {0}")]
    Backend(String),
}
