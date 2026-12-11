//! `aegis-mcp-server` entry point.
#![forbid(unsafe_code)]
#![allow(unreachable_pub)] // binary crate: nothing is exported

mod config;
mod inbox;
mod server;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use axum::{
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::Response,
};
use clap::{Parser, ValueEnum};
use core_guardrails::{Journal, PolicyEngine, Secret, SystemClock, intel::Intel};
use rmcp::{
    ServiceExt,
    transport::{
        stdio,
        streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
        },
    },
};
use skill_database::pg::PgExecutor;

use crate::config::AppConfig;
use crate::server::AegisServer;

const LIVE_CONFIRMATION: &str = "I_UNDERSTAND_THE_RISK";

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Transport {
    Stdio,
    Http,
}

#[derive(Debug, Parser)]
#[command(
    name = "aegis-mcp-server",
    version,
    about = "AegisRust: defensive-only blue team MCP server"
)]
struct Cli {
    /// Transport. `http` needs AEGIS_HTTP_TOKEN.
    #[arg(long, value_enum, default_value_t = Transport::Stdio)]
    transport: Transport,
    /// HTTP bind address. Non-loopback binds are refused.
    #[arg(long, default_value = "127.0.0.1:8080")]
    http_bind: SocketAddr,
    /// TOML config file.
    #[arg(long, env = "AEGIS_CONFIG")]
    config: Option<PathBuf>,
    /// Leave dry-run mode. Also needs AEGIS_CONFIRM_LIVE and AEGIS_HITL_SECRET.
    #[arg(long)]
    live: bool,
    /// PostgreSQL URL for the database skill.
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn require_bearer(
    State(token): State<Arc<String>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    match presented {
        Some(t) if constant_time_eq(t.as_bytes(), token.as_bytes()) => Ok(next.run(req).await),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

fn build_policy(cli: &Cli, cfg: &mut AppConfig) -> Result<PolicyEngine> {
    if let Ok(secret) = std::env::var("AEGIS_HITL_SECRET") {
        cfg.policy.hitl_secret = Some(Secret::new(secret));
    }
    if cli.live {
        if std::env::var("AEGIS_CONFIRM_LIVE").as_deref() != Ok(LIVE_CONFIRMATION) {
            bail!("--live needs AEGIS_CONFIRM_LIVE={LIVE_CONFIRMATION}");
        }
        if cfg.policy.hitl_secret.is_none() {
            bail!(
                "--live needs AEGIS_HITL_SECRET (>= 32 bytes) so high-risk actions can be approved"
            );
        }
        cfg.policy.dry_run = false;
    } else if !cfg.policy.dry_run {
        bail!("config sets dry_run = false but --live was not given; refusing to guess");
    }
    PolicyEngine::new(cfg.policy.clone()).context("invalid policy")
}

#[tokio::main]
async fn main() -> Result<()> {
    // Logs go to stderr: stdout is the JSON-RPC channel in stdio mode.
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let mut cfg = match &cli.config {
        Some(p) => AppConfig::from_toml_str(
            &tokio::fs::read_to_string(p)
                .await
                .with_context(|| format!("read {}", p.display()))?,
        )?,
        None => AppConfig::default(),
    };
    let policy = build_policy(&cli, &mut cfg)?;
    let clock: Arc<dyn core_guardrails::Clock> = Arc::new(SystemClock);
    let (journal, past) = if let Some(p) = &cfg.journal_path {
        Journal::open(p, clock.clone()).with_context(|| format!("journal {}", p.display()))?
    } else {
        tracing::warn!("no journal_path: memory and audit trail are lost on restart");
        (Journal::in_memory(clock.clone()), Vec::new())
    };
    let journal = Arc::new(journal);
    let policy = policy.with_journal(journal.clone(), &past);
    let intel = Intel::new(
        journal,
        &past,
        cfg.policy.min_ttl_secs.max(300),
        cfg.policy.max_ttl_secs,
    );
    tracing::info!(journal_entries = past.len(), "aegis_memory_loaded");
    let pg = match &cli.database_url {
        Some(url) => Some(PgExecutor::new(
            sqlx::PgPool::connect(url)
                .await
                .context("connect database")?,
        )),
        None => None,
    };
    if let Some(dir) = &cfg.approval_inbox_dir {
        inbox::ensure_dir(dir).with_context(|| format!("approval inbox {}", dir.display()))?;
    }
    // A bad sink fails start-up: better than discovering it mid-incident.
    let notifier = aegis_notify::Notifier::from_config(&cfg.notify).context("[notify] config")?;
    tracing::info!(
        dry_run = policy.is_dry_run(),
        notify = notifier.is_enabled(),
        approval_inbox = cfg.approval_inbox_dir.is_some(),
        "aegis_start"
    );
    let server = AegisServer::new(policy, intel, &cfg, pg, Some(notifier), &past);

    match cli.transport {
        Transport::Stdio => {
            let running = server
                .serve(stdio())
                .await
                .context("start stdio transport")?;
            running.waiting().await?;
        }
        Transport::Http => {
            if !cli.http_bind.ip().is_loopback() {
                bail!(
                    "refusing to bind {}: put a TLS reverse proxy in front and bind loopback",
                    cli.http_bind
                );
            }
            let token = std::env::var("AEGIS_HTTP_TOKEN")
                .context("http transport needs AEGIS_HTTP_TOKEN")?;
            if token.len() < 24 {
                bail!("AEGIS_HTTP_TOKEN must be at least 24 characters");
            }
            let service: StreamableHttpService<AegisServer, LocalSessionManager> =
                StreamableHttpService::new(
                    move || Ok(server.clone()),
                    Arc::default(),
                    StreamableHttpServerConfig::default(),
                );
            let app = axum::Router::new().route_service("/mcp", service).layer(
                middleware::from_fn_with_state(Arc::new(token), require_bearer),
            );
            let listener = tokio::net::TcpListener::bind(cli.http_bind).await?;
            tracing::info!(bind = %cli.http_bind, "aegis_http_listening");
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
        }
    }
    Ok(())
}
