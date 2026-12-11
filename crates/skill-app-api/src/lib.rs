//! # skill-app-api
//!
//! Application layer defence: find OWASP style attacks in HTTP logs and
//! revoke hijacked JWT sessions. All regexes are linear time (the `regex`
//! crate has no backtracking), so hostile log lines cannot cause `ReDoS`.
#![forbid(unsafe_code)]

pub mod detect;
pub mod logs;
pub mod revoke;

pub use detect::{Category, Finding, LogEvent, Severity, analyze_event};
pub use logs::{parse_line, read_tail};
pub use revoke::{
    AppSkill, InMemoryRevocations, JWT_REVOKED_KIND, JournaledRevocations, RevocationStore,
};
