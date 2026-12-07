//! `aegis-approve`: the human side of Human-in-the-Loop.
//!
//! Prints a short-lived token bound to one action and one target. The secret
//! comes only from `AEGIS_HITL_SECRET`, never from argv, so it stays out of
//! shell history and process listings.
#![forbid(unsafe_code)]

use std::io::Write;

use anyhow::{Context, Result};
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
    writeln!(std::io::stdout(), "{token}")?;
    Ok(())
}
