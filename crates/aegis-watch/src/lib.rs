//! `aegis-watch`: the always-on half of AegisRust.
//!
//! The MCP server only acts when an agent calls it. This daemon closes the
//! loop: it tails access logs, watches PostgreSQL sessions and processes,
//! correlates findings into alerts, records them in a hash-chained journal,
//! notifies humans and (optionally) starts the defensive agent with a
//! sanitised prompt. It never mitigates anything itself: every action still
//! goes through the MCP server and its policy engine.
#![forbid(unsafe_code)]

pub mod agent;
pub mod anchor;
pub mod config;
pub mod correlate;
pub mod tail;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aegis_notify::{Level, Message, Notifier};
use core_guardrails::{Clock, Journal, JournalEntry};
use skill_app_api::{analyze_event, parse_line};
use skill_database::{DbExecutor, assess_query};
use skill_host_container::scan_proc;
use tokio::sync::mpsc;

use crate::agent::{AgentRunner, build_prompt};
use crate::config::WatchConfig;
use crate::correlate::{Alert, Cooldown, LogCorrelator, RateLimiter, db_alert, proc_alert};
use crate::tail::LogTailer;

/// Queue between the watcher and the agent worker.
pub const AGENT_QUEUE: usize = 64;
/// Most alerts handed to one agent run.
const MAX_BATCH: usize = 20;

/// Fire-and-forget notification.
pub fn notify(n: &Arc<Notifier>, level: Level, title: String, body: String) {
    if !n.is_enabled() {
        return;
    }
    let n = n.clone();
    drop(tokio::spawn(async move {
        let msg = Message { level, title, body };
        for d in n.send(&msg).await {
            if !d.ok {
                tracing::warn!(sink = d.sink, "notification_not_delivered");
            }
        }
    }));
}

fn journal(j: &Journal, kind: &str, data: serde_json::Value) {
    if let Err(e) = j.append(kind, data) {
        tracing::error!(error = %e, kind, "journal_append_failed");
    }
}

/// Polls every source once per tick.
pub struct Watcher<D: DbExecutor> {
    cfg: WatchConfig,
    tailers: Vec<LogTailer>,
    correlator: LogCorrelator,
    cooldown: Cooldown,
    db: Option<D>,
    journal: Arc<Journal>,
    notifier: Arc<Notifier>,
    agent_tx: Option<mpsc::Sender<Alert>>,
    anchors: HashMap<PathBuf, anchor::Anchor>,
    next_anchor_due: u64,
}

impl<D: DbExecutor> std::fmt::Debug for Watcher<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watcher")
            .field("files", &self.tailers.len())
            .field("db", &self.db.is_some())
            .field("agent", &self.agent_tx.is_some())
            .finish_non_exhaustive()
    }
}

impl<D: DbExecutor> Watcher<D> {
    /// Build a watcher. `agent_tx` is `None` when no agent is configured.
    #[must_use]
    pub fn new(
        cfg: WatchConfig,
        db: Option<D>,
        journal: Arc<Journal>,
        notifier: Arc<Notifier>,
        agent_tx: Option<mpsc::Sender<Alert>>,
    ) -> Self {
        let tailers = cfg
            .logs
            .files
            .iter()
            .map(|p| LogTailer::new(p.clone(), cfg.logs.from_start))
            .collect();
        Self {
            correlator: LogCorrelator::new(
                cfg.logs.window_secs,
                cfg.logs.min_findings,
                cfg.logs.min_severity,
            ),
            cooldown: Cooldown::new(cfg.cooldown_secs),
            tailers,
            db,
            journal,
            notifier,
            agent_tx,
            anchors: HashMap::new(),
            next_anchor_due: 0,
            cfg,
        }
    }

    /// Restore the last anchors from this watcher's own journal, so a
    /// restart cannot be used to make it forget what it saw.
    #[must_use]
    pub fn with_history(mut self, past: &[JournalEntry]) -> Self {
        self.anchors = anchor::replay(past);
        self
    }

    /// Verify and anchor every configured journal when due.
    async fn run_anchors(&mut self, now: u64) {
        let Some(cfg) = self.cfg.anchor.clone() else {
            return;
        };
        if now < self.next_anchor_due {
            return;
        }
        self.next_anchor_due = now.saturating_add(cfg.interval_secs);
        for path in cfg.journals {
            let prev = self.anchors.get(&path).cloned();
            let p2 = path.clone();
            let outcome = match tokio::task::spawn_blocking(move || {
                anchor::check(&p2, prev.as_ref())
            })
            .await
            {
                Ok(o) => o,
                Err(e) => anchor::AnchorOutcome::Broken {
                    error: e.to_string(),
                },
            };
            let shown = path.display().to_string();
            match outcome {
                anchor::AnchorOutcome::Ok { head } => {
                    journal(
                        &self.journal,
                        anchor::ANCHOR_KIND,
                        serde_json::json!({"path": shown, "seq": head.seq, "hash": head.hash}),
                    );
                    notify(
                        &self.notifier,
                        Level::Info,
                        format!("Journal anchor: {shown}"),
                        format!(
                            "entries: {}
head hash: {}

Keep this message. It proves the journal had this head at this time;                              a later truncation or rewrite will not match it.",
                            head.seq, head.hash
                        ),
                    );
                    self.anchors.insert(path, head);
                }
                anchor::AnchorOutcome::Broken { error } => {
                    tracing::error!(path = %shown, error = %error, "journal_broken");
                    journal(
                        &self.journal,
                        "journal_tamper",
                        serde_json::json!({"path": shown, "error": error}),
                    );
                    notify(
                        &self.notifier,
                        Level::Critical,
                        format!("Journal integrity FAILED: {shown}"),
                        format!(
                            "{error}

The audit trail may have been tampered with. Investigate before trusting it."
                        ),
                    );
                }
                anchor::AnchorOutcome::Rewritten { detail } => {
                    tracing::error!(path = %shown, detail = %detail, "journal_rewritten");
                    journal(
                        &self.journal,
                        "journal_tamper",
                        serde_json::json!({"path": shown, "error": detail}),
                    );
                    notify(
                        &self.notifier,
                        Level::Critical,
                        format!("Journal truncated or rewritten: {shown}"),
                        format!(
                            "{detail}

Compare with the last 'Journal anchor' message. Treat this host as compromised until explained."
                        ),
                    );
                }
            }
        }
    }

    /// One polling round. Returns the alerts raised (after cooldown).
    pub async fn tick(&mut self, now: u64) -> Vec<Alert> {
        let mut raw = Vec::new();
        for t in &mut self.tailers {
            match t.poll() {
                Ok(lines) => {
                    for line in lines {
                        if let Some(ev) = parse_line(&line)
                            && let Some(f) = analyze_event(&ev)
                            && let Some(a) = self.correlator.feed(f, now)
                        {
                            raw.push(a);
                        }
                    }
                }
                Err(e) => tracing::warn!(path = %t.path().display(), error = %e, "tail_failed"),
            }
        }
        self.correlator.gc(now);

        if self.cfg.processes.enabled {
            let root: PathBuf = self.cfg.processes.proc_root.clone();
            match tokio::task::spawn_blocking(move || scan_proc(&root, 256)).await {
                Ok(found) => raw.extend(found.iter().map(proc_alert)),
                Err(e) => tracing::warn!(error = %e, "proc_scan_failed"),
            }
        }

        if let Some(db) = &self.db {
            match db
                .active_sessions(self.cfg.database.min_duration_ms, 50)
                .await
            {
                Ok(sessions) => {
                    for s in sessions {
                        let a = assess_query(&s.query);
                        if a.score >= self.cfg.database.score_threshold {
                            raw.push(db_alert(&s, &a));
                        }
                    }
                }
                Err(e) => tracing::warn!(error = %e, "db_watch_failed"),
            }
        }

        self.run_anchors(now).await;

        let fresh: Vec<Alert> = raw
            .into_iter()
            .filter(|a| self.cooldown.allow(&a.key, now))
            .collect();
        let min_level = self.cfg.agent.as_ref().map(|a| a.min_level);
        for a in &fresh {
            tracing::warn!(key = %a.key, level = ?a.level, summary = %a.summary, "watch_alert");
            journal(
                &self.journal,
                "watch_alert",
                serde_json::json!({"key": a.key, "level": a.level, "source": a.source, "summary": a.summary}),
            );
            let to_agent =
                matches!((&self.agent_tx, min_level), (Some(_), Some(l)) if a.level >= l);
            notify(
                &self.notifier,
                a.level,
                format!("Alert: {}", a.summary),
                format!(
                    "key: {}\nsource: {}\nagent: {}\n\nevidence (attacker controlled):\n{}",
                    a.key,
                    a.source,
                    if to_agent {
                        "triggered"
                    } else {
                        "not triggered"
                    },
                    a.evidence.join("\n")
                ),
            );
            if to_agent
                && let Some(tx) = &self.agent_tx
                && tx.try_send(a.clone()).is_err()
            {
                tracing::error!(key = %a.key, "agent_queue_full");
                notify(
                    &self.notifier,
                    Level::Critical,
                    "Agent queue full".into(),
                    format!(
                        "Alert {} was not handed to the agent. A human must look.",
                        a.key
                    ),
                );
            }
        }
        fresh
    }
}

/// Consumes alerts, batches them and runs the agent under a rate limit.
pub async fn agent_worker(
    mut rx: mpsc::Receiver<Alert>,
    runner: AgentRunner,
    mut limiter: RateLimiter,
    batch_window: Duration,
    journal_h: Arc<Journal>,
    notifier: Arc<Notifier>,
    clock: Arc<dyn Clock>,
) {
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + batch_window;
        while batch.len() < MAX_BATCH {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(a)) => batch.push(a),
                _ => break,
            }
        }
        let keys: Vec<&str> = batch.iter().map(|a| a.key.as_str()).collect();
        if !limiter.allow(clock.now_unix()) {
            tracing::error!(alerts = batch.len(), "agent_rate_limited");
            journal(
                &journal_h,
                "agent_rate_limited",
                serde_json::json!({"alerts": keys}),
            );
            notify(
                &notifier,
                Level::Critical,
                "Agent rate limit reached".into(),
                format!(
                    "{} alert(s) were NOT handled by the agent and need a human:\n{}",
                    batch.len(),
                    keys.join("\n")
                ),
            );
            continue;
        }
        journal(
            &journal_h,
            "agent_run_started",
            serde_json::json!({"alerts": keys}),
        );
        tracing::info!(alerts = batch.len(), "agent_run_started");
        match runner.run(&build_prompt(&batch)).await {
            Ok(run) => {
                journal(
                    &journal_h,
                    "agent_run_finished",
                    serde_json::json!({
                        "alerts": keys,
                        "exit_code": run.exit_code,
                        "timed_out": run.timed_out,
                        "duration_ms": run.duration_ms,
                    }),
                );
                let ok = run.exit_code == Some(0);
                notify(
                    &notifier,
                    if ok { Level::Info } else { Level::Warning },
                    format!(
                        "Agent run {} for {} alert(s)",
                        if run.timed_out {
                            "timed out"
                        } else if ok {
                            "finished"
                        } else {
                            "failed"
                        },
                        batch.len()
                    ),
                    format!(
                        "alerts:\n{}\n\nagent output (tail):\n{}",
                        keys.join("\n"),
                        run.output_tail
                    ),
                );
            }
            Err(e) => {
                tracing::error!(error = %e, "agent_spawn_failed");
                journal(
                    &journal_h,
                    "agent_spawn_failed",
                    serde_json::json!({"alerts": keys, "error": e.to_string()}),
                );
                notify(
                    &notifier,
                    Level::Critical,
                    "Agent could not start".into(),
                    format!("{e}\nAlerts need a human:\n{}", keys.join("\n")),
                );
            }
        }
    }
}
