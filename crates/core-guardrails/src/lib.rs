//! # core-guardrails
//!
//! Safety kernel of `AegisRust`. Every skill crate must call
//! [`PolicyEngine::evaluate`] before changing anything and must pass all
//! attacker controlled text through [`sanitize_untrusted_telemetry`].
#![forbid(unsafe_code)]

mod clock;
mod config;
mod engine;
mod error;
mod hitl;
pub mod intel;
pub mod journal;
mod report;
mod sanitize;

pub use clock::{Clock, ManualClock, SystemClock};
pub use config::{MIN_SECRET_LEN, PolicyConfig, Secret};
pub use engine::{ActionRequest, Decision, PolicyEngine, RiskTier};
pub use error::GuardrailError;
pub use journal::{Journal, JournalEntry, read_journal, verify_entries};
pub use report::{ActionReport, ActionStatus, SkillError};
pub use sanitize::{REDACTION, SanitizedTelemetry, sanitize_untrusted_telemetry};

#[cfg(test)]
mod tests;
