//! `aegis-watch` entry point.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aegis_notify::Notifier;
use aegis_watch::{
    AGENT_QUEUE, Watcher, agent::AgentRunner, agent_worker, config::WatchConfig,
    correlate::RateLimiter,
};
use anyhow::{Context, Result, bail};
use clap::Parser;
use core_guardrails::{Clock, Journal, SystemClock};
use skill_database::pg::PgExecutor;
use tokio::sync::mpsc;

#[derive(Debug, Parser)]
#[command(
    name = "aegis-watch",
    version,
    about = "AegisRust watcher: detects, journals, notifies humans and triggers the defensive agent"
)]
struct Cli {
    /// TOML config file.
    #[arg(long, env = "AEGIS_WATCH_CONFIG")]
    config: PathBuf,
    /// Validate the config and notification sinks, then exit.
    #[arg(long)]
    check: bool,
    /// Run a single polling round, then exit (cron / testing).
    #[arg(long)]
    once: bool,
    /// PostgreSQL URL for the database watch (least-privilege role).
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,
}

fn open_journal(cfg: &WatchConfig, clock: &Arc<dyn Clock>) -> Result<Journal> {
    if let Some(p) = &cfg.journal_path {
        Ok(Journal::open(p, clock.clone())
            .with_context(|| format!("journal {}", p.display()))?
            .0)
    } else {
        tracing::warn!("no journal_path: alerts are not recorded across restarts");
        Ok(Journal::in_memory(clock.clone()))
    }
}

/// Environment the agent must not inherit, on top of the always-scrubbed set.
fn scrub_list(cfg: &WatchConfig) -> Vec<String> {
    let mut scrub = cfg
        .agent
        .as_ref()
        .map(|a| a.scrub_env.clone())
        .unwrap_or_default();
    if let Some(t) = &cfg.notify.telegram {
        scrub.push(t.bot_token_env.clone());
    }
    if let Some(s) = &cfg.notify.slack {
        scrub.push(s.webhook_url_env.clone());
    }
    if let Some(b) = cfg
        .notify
        .webhook
        .as_ref()
        .and_then(|w| w.bearer_env.clone())
    {
        scrub.push(b);
    }
    scrub
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let text = tokio::fs::read_to_string(&cli.config)
        .await
        .with_context(|| format!("read {}", cli.config.display()))?;
    let cfg = WatchConfig::from_toml_str(&text).context("invalid config")?;
    let notifier = Arc::new(Notifier::from_config(&cfg.notify).context("[notify] config")?);
    if cfg.database.enabled && cli.database_url.is_none() {
        bail!("database.enabled needs DATABASE_URL");
    }
    if cli.check {
        tracing::info!(
            notify = notifier.is_enabled(),
            agent = cfg.agent.is_some(),
            "config_ok"
        );
        return Ok(());
    }

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let journal = Arc::new(open_journal(&cfg, &clock)?);
    let db = match (&cli.database_url, cfg.database.enabled) {
        (Some(url), true) => Some(PgExecutor::new(
            sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .connect(url)
                .await
                .context("connect database")?,
        )),
        _ => None,
    };

    let agent_tx = match &cfg.agent {
        Some(a) => {
            let (tx, rx) = mpsc::channel(AGENT_QUEUE);
            let scrub = scrub_list(&cfg);
            let runner = AgentRunner::new(
                a.command.clone(),
                Duration::from_secs(a.timeout_secs),
                &scrub,
            );
            let worker = agent_worker(
                rx,
                runner,
                RateLimiter::new(a.max_runs_per_hour),
                Duration::from_secs(a.batch_window_secs),
                journal.clone(),
                notifier.clone(),
                clock.clone(),
            );
            if cli.once {
                // Run the worker to completion after the single tick below.
                Some((tx, Some(worker)))
            } else {
                drop(tokio::spawn(worker));
                Some((tx, None))
            }
        }
        None => None,
    };
    let (tx, pending_worker) = match agent_tx {
        Some((tx, w)) => (Some(tx), w),
        None => (None, None),
    };

    let interval = Duration::from_secs(cfg.poll_interval_secs);
    tracing::info!(
        files = cfg.logs.files.len(),
        database = db.is_some(),
        processes = cfg.processes.enabled,
        agent = tx.is_some(),
        notify = notifier.is_enabled(),
        "aegis_watch_start"
    );
    let mut watcher = Watcher::new(cfg, db, journal, notifier, tx);

    if cli.once {
        let alerts = watcher.tick(clock.now_unix()).await;
        tracing::info!(alerts = alerts.len(), "tick_done");
        drop(watcher); // closes the queue so the worker drains and ends
        if let Some(w) = pending_worker {
            w.await;
        }
        // Give in-flight notifications a moment to leave.
        tokio::time::sleep(Duration::from_secs(2)).await;
        return Ok(());
    }

    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                watcher.tick(clock.now_unix()).await;
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("aegis_watch_stop");
                return Ok(());
            }
        }
    }
}
