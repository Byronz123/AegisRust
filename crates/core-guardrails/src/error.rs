//! Error type for every guardrail decision.

use thiserror::Error;

/// Reasons the guardrails refuse an action or fail to start.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GuardrailError {
    /// The target is on an immutable or configured protected list.
    #[error("target '{target}' is protected: {reason}")]
    ProtectedTarget {
        /// The refused target, as given by the caller.
        target: String,
        /// Human readable reason.
        reason: String,
    },

    /// Too many mutating actions inside the sliding window.
    #[error("circuit breaker open: more than {limit} mutating actions per 60s")]
    CircuitBreakerTripped {
        /// Configured limit.
        limit: usize,
    },

    /// A high risk live action was requested without a token.
    #[error("action '{action}' is high risk and needs a human approval token")]
    HitlApprovalRequired {
        /// Action name.
        action: String,
    },

    /// Token malformed, forged, expired, or bound to other parameters.
    #[error("approval token rejected: {0}")]
    InvalidHitlToken(&'static str),

    /// Token was already used once.
    #[error("approval token already used")]
    HitlTokenReplayed,

    /// A request field failed basic validation.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// The audit journal is unreadable, tampered with, or cannot be written.
    #[error("journal error: {0}")]
    Journal(String),

    /// Configuration is unusable. The server must refuse to start.
    #[error("invalid configuration: {0}")]
    Config(String),
}
