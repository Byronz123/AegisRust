//! # aegis-notify
//!
//! Sends short, plain-text messages to humans: approval requests, executed
//! actions and watcher alerts.
//!
//! Safety rules:
//! * secrets (bot token, webhook URL, bearer) come only from environment
//!   variables named in the config, and never appear in logs or errors
//!   (`reqwest::Error::without_url` strips the URL that carries the token);
//! * only `https://` endpoints, except `http://` on loopback for tests;
//! * message text is stripped of control characters, length-capped, sent as
//!   plain text to Telegram (no `parse_mode`) and escaped for Slack so
//!   attacker text cannot inject `@channel` pings or links;
//! * delivery is best effort: a failing sink never blocks a defence action.
#![forbid(unsafe_code)]

use std::fmt;
use std::time::Duration;

use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

const MAX_TEXT: usize = 3500;

/// Configuration errors.
#[derive(Debug, Error)]
pub enum NotifyError {
    /// Bad or missing setting.
    #[error("notify config: {0}")]
    Config(String),
}

fn default_timeout() -> u64 {
    10
}
fn default_tg_env() -> String {
    "AEGIS_TELEGRAM_BOT_TOKEN".into()
}
fn default_tg_api() -> String {
    "https://api.telegram.org".into()
}
fn default_slack_env() -> String {
    "AEGIS_SLACK_WEBHOOK_URL".into()
}

/// Telegram bot sink.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramConfig {
    /// Chat or channel id that receives messages.
    pub chat_id: String,
    /// Environment variable holding the bot token.
    #[serde(default = "default_tg_env")]
    pub bot_token_env: String,
    /// API base URL (override only for tests).
    #[serde(default = "default_tg_api")]
    pub api_base: String,
}

/// Slack incoming-webhook sink.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig {
    /// Environment variable holding the webhook URL.
    #[serde(default = "default_slack_env")]
    pub webhook_url_env: String,
}

/// Generic JSON webhook sink (`{"level","title","body"}`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Endpoint URL.
    pub url: String,
    /// Optional environment variable holding a bearer token.
    #[serde(default)]
    pub bearer_env: Option<String>,
}

/// `[notify]` table.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyConfig {
    /// Telegram sink.
    #[serde(default)]
    pub telegram: Option<TelegramConfig>,
    /// Slack sink.
    #[serde(default)]
    pub slack: Option<SlackConfig>,
    /// Generic webhook sink.
    #[serde(default)]
    pub webhook: Option<WebhookConfig>,
    /// Per-request timeout.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

/// Importance of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// FYI.
    Info,
    /// Needs a look.
    Warning,
    /// Needs a human now (approval, high severity alert).
    Critical,
}

/// A message to humans.
#[derive(Debug, Clone)]
pub struct Message {
    /// Importance.
    pub level: Level,
    /// One line.
    pub title: String,
    /// Details (may contain attacker text: it is cleaned before sending).
    pub body: String,
}

/// Remove control characters (keep newlines) and cap the length.
#[must_use]
pub fn clean_text(s: &str) -> String {
    let mut out: String = s
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(MAX_TEXT)
        .collect();
    if s.chars().count() > MAX_TEXT {
        out.push_str("\n[truncated]");
    }
    out
}

/// Escape Slack control sequences (`<!channel>`, `<url|text>`).
#[must_use]
pub fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn check_url(raw: &str) -> Result<Url, NotifyError> {
    let url = Url::parse(raw).map_err(|_| NotifyError::Config("invalid URL".into()))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    match url.scheme() {
        "https" => Ok(url),
        "http" if loopback => Ok(url),
        _ => Err(NotifyError::Config(
            "only https URLs are allowed (http only on loopback)".into(),
        )),
    }
}

fn env_secret(lookup: &dyn Fn(&str) -> Option<String>, name: &str) -> Result<String, NotifyError> {
    lookup(name)
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| NotifyError::Config(format!("environment variable {name} is not set")))
}

enum Sink {
    Telegram { endpoint: Url, chat_id: String },
    Slack { url: Url },
    Webhook { url: Url, bearer: Option<String> },
}

impl Sink {
    fn name(&self) -> &'static str {
        match self {
            Self::Telegram { .. } => "telegram",
            Self::Slack { .. } => "slack",
            Self::Webhook { .. } => "webhook",
        }
    }
}

/// Configured set of sinks. `Debug` never prints secrets.
pub struct Notifier {
    client: reqwest::Client,
    sinks: Vec<Sink>,
}

impl fmt::Debug for Notifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Notifier")
            .field(
                "sinks",
                &self.sinks.iter().map(Sink::name).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// Delivery result per sink.
#[derive(Debug, Clone, Serialize)]
pub struct Delivery {
    /// Sink name.
    pub sink: &'static str,
    /// Delivered.
    pub ok: bool,
    /// Error text without secrets.
    pub error: Option<String>,
}

impl Notifier {
    /// Build from config and environment. Fails on any bad sink so a typo is
    /// noticed at start, not during an incident.
    pub fn from_config(cfg: &NotifyConfig) -> Result<Self, NotifyError> {
        Self::from_config_with(cfg, &|k| std::env::var(k).ok())
    }

    /// Like [`Self::from_config`] with an explicit secret lookup (tests, vaults).
    pub fn from_config_with(
        cfg: &NotifyConfig,
        lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, NotifyError> {
        let mut sinks = Vec::new();
        if let Some(t) = &cfg.telegram {
            let token = env_secret(lookup, &t.bot_token_env)?;
            if !token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-'))
            {
                return Err(NotifyError::Config(
                    "telegram bot token has unexpected characters".into(),
                ));
            }
            if t.chat_id.trim().is_empty() {
                return Err(NotifyError::Config("telegram chat_id is empty".into()));
            }
            let base = check_url(&t.api_base)?;
            // Real bot tokens contain ':', so `Url::join` would read the
            // first segment as a URL scheme. Build the path explicitly.
            let endpoint = reqwest::Url::parse(&format!(
                "{}/bot{token}/sendMessage",
                base.as_str().trim_end_matches('/')
            ))
            .map_err(|_| NotifyError::Config("cannot build telegram URL".into()))?;
            sinks.push(Sink::Telegram {
                endpoint,
                chat_id: t.chat_id.clone(),
            });
        }
        if let Some(s) = &cfg.slack {
            sinks.push(Sink::Slack {
                url: check_url(&env_secret(lookup, &s.webhook_url_env)?)?,
            });
        }
        if let Some(w) = &cfg.webhook {
            let bearer = w
                .bearer_env
                .as_deref()
                .map(|n| env_secret(lookup, n))
                .transpose()?;
            sinks.push(Sink::Webhook {
                url: check_url(&w.url)?,
                bearer,
            });
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_secs.clamp(1, 60)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| NotifyError::Config(e.without_url().to_string()))?;
        Ok(Self { client, sinks })
    }

    /// True when at least one sink is configured.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        !self.sinks.is_empty()
    }

    /// Send to every sink, one retry each. Never fails the caller.
    pub async fn send(&self, msg: &Message) -> Vec<Delivery> {
        let tag = match msg.level {
            Level::Info => "INFO",
            Level::Warning => "WARNING",
            Level::Critical => "CRITICAL",
        };
        let text = clean_text(&format!("[AegisRust {tag}] {}\n\n{}", msg.title, msg.body));
        let mut out = Vec::new();
        for sink in &self.sinks {
            let mut last = None;
            for _attempt in 0..2 {
                match self.post(sink, msg, &text).await {
                    Ok(()) => {
                        last = None;
                        break;
                    }
                    Err(e) => last = Some(e),
                }
            }
            if let Some(e) = &last {
                tracing::warn!(sink = sink.name(), error = %e, "notify_failed");
            }
            out.push(Delivery {
                sink: sink.name(),
                ok: last.is_none(),
                error: last,
            });
        }
        out
    }

    async fn post(&self, sink: &Sink, msg: &Message, text: &str) -> Result<(), String> {
        let req = match sink {
            Sink::Telegram { endpoint, chat_id } => self
                .client
                .post(endpoint.clone())
                .json(&json!({"chat_id": chat_id, "text": text, "disable_web_page_preview": true})),
            Sink::Slack { url } => self
                .client
                .post(url.clone())
                .json(&json!({"text": slack_escape(text)})),
            Sink::Webhook { url, bearer } => {
                let r = self.client.post(url.clone()).json(&json!({
                    "level": msg.level,
                    "title": clean_text(&msg.title),
                    "body": clean_text(&msg.body),
                }));
                match bearer {
                    Some(b) => r.bearer_auth(b),
                    None => r,
                }
            }
        };
        let resp = req.send().await.map_err(|e| e.without_url().to_string())?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(format!("http status {}", resp.status().as_u16()))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
    use serde_json::Value;

    use super::*;

    type Seen = Arc<Mutex<Vec<(String, Value, Option<String>)>>>;

    async fn capture(
        State(s): State<Seen>,
        uri: axum::http::Uri,
        h: HeaderMap,
        Json(v): Json<Value>,
    ) -> &'static str {
        let auth = h
            .get("authorization")
            .map(|v| v.to_str().unwrap_or_default().to_owned());
        s.lock().unwrap().push((uri.path().to_owned(), v, auth));
        "ok"
    }

    async fn failing() -> (axum::http::StatusCode, &'static str) {
        (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "no")
    }

    async fn mock() -> (String, Seen) {
        let seen: Seen = Arc::default();
        let app = Router::new()
            .route("/fail", post(failing))
            .fallback(post(capture))
            .with_state(seen.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://127.0.0.1:{}", addr.port()), seen)
    }

    fn msg(body: &str) -> Message {
        Message {
            level: Level::Critical,
            title: "approval needed".into(),
            body: body.into(),
        }
    }

    #[test]
    fn rejects_insecure_urls_and_missing_env() {
        assert!(check_url("http://example.com/hook").is_err());
        assert!(check_url("ftp://x").is_err());
        assert!(check_url("https://hooks.slack.com/x").is_ok());
        assert!(check_url("http://127.0.0.1:9/x").is_ok());
        let cfg = NotifyConfig {
            slack: Some(SlackConfig {
                webhook_url_env: "AEGIS_TEST_DEFINITELY_UNSET".into(),
            }),
            ..NotifyConfig::default()
        };
        assert!(Notifier::from_config(&cfg).is_err());
    }

    #[test]
    fn text_is_cleaned_and_slack_is_escaped() {
        assert_eq!(clean_text("a\u{1b}[31mb\nc\u{0}"), "a[31mb\nc");
        assert!(clean_text(&"x".repeat(10_000)).ends_with("[truncated]"));
        assert_eq!(
            slack_escape("<!channel> <http://evil|click> & co"),
            "&lt;!channel&gt; &lt;http://evil|click&gt; &amp; co"
        );
    }

    #[tokio::test]
    async fn delivers_to_all_sinks_without_leaking_secrets() {
        let (base, seen) = mock().await;
        let cfg: NotifyConfig = serde_json::from_value(serde_json::json!({
            "telegram": {"chat_id": "42", "bot_token_env": "AEGIS_T_TG", "api_base": base},
            "slack": {"webhook_url_env": "AEGIS_T_SLACK"},
            "webhook": {"url": format!("{base}/generic"), "bearer_env": "AEGIS_T_BEARER"}
        }))
        .unwrap();
        let lookup = env(&[
            ("AEGIS_T_TG", "123:abc".into()),
            ("AEGIS_T_SLACK", format!("{base}/slack")),
            ("AEGIS_T_BEARER", "s3cret".into()),
        ]);
        let n = Notifier::from_config_with(&cfg, &lookup).unwrap();
        assert!(!format!("{n:?}").contains("123:abc"));
        let res = n.send(&msg("<!channel> pid:7 \u{1b}[0m")).await;
        assert!(res.iter().all(|d| d.ok), "{res:?}");
        let seen = seen.lock().unwrap();
        let tg = seen
            .iter()
            .find(|s| s.0 == "/bot123:abc/sendMessage")
            .expect("telegram");
        assert_eq!(tg.1["chat_id"], "42");
        assert!(tg.1.get("parse_mode").is_none());
        let sl = seen.iter().find(|s| s.0 == "/slack").expect("slack");
        assert!(sl.1["text"].as_str().unwrap().contains("&lt;!channel&gt;"));
        let wh = seen.iter().find(|s| s.0 == "/generic").expect("webhook");
        assert_eq!(wh.2.as_deref(), Some("Bearer s3cret"));
        assert_eq!(wh.1["level"], "critical");
    }

    #[tokio::test]
    async fn failures_are_reported_not_panicking_and_hide_token() {
        let (base, _) = mock().await;
        let cfg: NotifyConfig = serde_json::from_value(serde_json::json!({
            "telegram": {"chat_id": "1", "bot_token_env": "AEGIS_T_TG2", "api_base": "http://127.0.0.1:1"},
            "webhook": {"url": format!("{base}/fail")}
        }))
        .unwrap();
        let res = Notifier::from_config_with(&cfg, &env(&[("AEGIS_T_TG2", "999:zzz".into())]))
            .unwrap()
            .send(&msg("x"))
            .await;
        assert!(res.iter().all(|d| !d.ok));
        for d in &res {
            assert!(
                !d.error.clone().unwrap_or_default().contains("999:zzz"),
                "{d:?}"
            );
        }
    }

    fn env(vars: &[(&str, String)]) -> impl Fn(&str) -> Option<String> + use<> {
        let m: std::collections::HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect();
        move |k| m.get(k).cloned()
    }
}
