//! `aegis-approve`: the human side of Human-in-the-Loop.
//!
//! Issues a short-lived token bound to one action and one target. The secret
//! comes only from `AEGIS_HITL_SECRET`, never from argv, so it stays out of
//! shell history and process listings.
//!
//! Without `--request-id` the token is printed for the human to hand over.
//! With `--request-id` it is dropped into the approval inbox, where the agent
//! collects it with `guardrails_check_approval`.
#![forbid(unsafe_code)]

// Shared with the server; this binary uses only the writing half.
#[allow(dead_code, unreachable_pub)]
#[path = "../inbox.rs"]
mod inbox;

use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Parser;
use core_guardrails::{PolicyConfig, PolicyEngine, Secret};

#[derive(Debug, Parser)]
#[command(
    name = "aegis-approve",
    version,
    about = "Issue a human approval token for one action"
)]
struct Cli {
    /// Tool name, e.g. db_terminate_session
    #[arg(long)]
    action: String,
    /// Exact target string, e.g. pid:4242 or docker:web-1
    #[arg(long)]
    target: String,
    /// Validity in seconds (capped by policy, default max 900).
    #[arg(long, default_value_t = 300)]
    ttl: u64,
    /// Request id from the approval notification. Delivers to the inbox.
    #[arg(long, requires = "inbox")]
    request_id: Option<String>,
    /// Approval inbox directory (the server's approval_inbox_dir).
    #[arg(long, env = "AEGIS_APPROVAL_INBOX")]
    inbox: Option<PathBuf>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let secret = std::env::var("AEGIS_HITL_SECRET")
        .context("set AEGIS_HITL_SECRET (same value as the server)")?;
    let cfg = PolicyConfig {
        hitl_secret: Some(Secret::new(secret)),
        ..PolicyConfig::default()
    };
    let engine = PolicyEngine::new(cfg)?;
    let token = engine.issue_approval_token(&cli.action, &cli.target, cli.ttl)?;
    let mut out = std::io::stdout();
    match (&cli.request_id, &cli.inbox) {
        (Some(id), Some(dir)) => {
            if !inbox::valid_request_id(id) {
                bail!("--request-id must be the 32 hex characters from the notification");
            }
            inbox::ensure_dir(dir).with_context(|| format!("inbox {}", dir.display()))?;
            inbox::write_token(dir, id, &token).context("write token")?;
            writeln!(
                out,
                "approved {} on {} (request {id}); the agent will collect it",
                cli.action, cli.target
            )?;
        }
        _ => writeln!(out, "{token}")?,
    }
    Ok(())
}
