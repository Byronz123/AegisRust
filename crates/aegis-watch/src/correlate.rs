//! Turns raw findings into alerts: per-IP sliding windows for web logs,
//! direct alerts for processes and database sessions, and a per-key cooldown
//! so one attacker does not produce a storm of notifications or agent runs.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use aegis_notify::Level;
use serde::Serialize;
use skill_app_api::{Category, Finding, Severity};
use skill_database::{DbSession, QueryAssessment};
use skill_host_container::{ProcFlag, SuspiciousProcess};

/// Bound on tracked IPs / keys, so memory stays flat under a flood.
const MAX_TRACKED: usize = 50_000;
/// Findings kept per IP.
const MAX_PER_IP: usize = 64;
/// Evidence lines per alert.
const MAX_EVIDENCE: usize = 5;

/// Something a human or the agent should look at.
#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    /// Dedup key: `log:ip:<ip>`, `db:pid:<pid>`, `proc:<pid>`.
    pub key: String,
    /// Importance.
    pub level: Level,
    /// `logs`, `database`, `processes`.
    pub source: &'static str,
    /// One line, built from trusted fields.
    pub summary: String,
    /// Attacker-influenced snippets. Sanitised before reaching any LLM.
    pub evidence: Vec<String>,
}

/// Sliding window per client IP.
#[derive(Debug)]
pub struct LogCorrelator {
    window_secs: u64,
    min_findings: u32,
    min_severity: Severity,
    per_ip: HashMap<IpAddr, VecDeque<(u64, Finding)>>,
}

impl LogCorrelator {
    /// New correlator.
    #[must_use]
    pub fn new(window_secs: u64, min_findings: u32, min_severity: Severity) -> Self {
        Self {
            window_secs,
            min_findings,
            min_severity,
            per_ip: HashMap::new(),
        }
    }

    /// Add one finding. Returns an alert when the IP crosses the threshold
    /// or sends a high-severity request.
    pub fn feed(&mut self, f: Finding, now: u64) -> Option<Alert> {
        if f.severity < self.min_severity {
            return None;
        }
        // The IP comes from the log line: only real addresses become keys.
        let ip: IpAddr = f.ip.trim().parse().ok()?;
        if self.per_ip.len() >= MAX_TRACKED && !self.per_ip.contains_key(&ip) {
            self.gc(now);
            if self.per_ip.len() >= MAX_TRACKED {
                tracing::warn!("correlator full; dropping finding");
                return None;
            }
        }
        let window = self.window_secs;
        let q = self.per_ip.entry(ip).or_default();
        q.push_back((now, f));
        while q.front().is_some_and(|(t, _)| t + window <= now) || q.len() > MAX_PER_IP {
            q.pop_front();
        }
        let high = q.iter().any(|(_, f)| f.severity == Severity::High);
        if !high && (q.len() as u64) < u64::from(self.min_findings) {
            return None;
        }
        let mut cats: Vec<Category> = q.iter().flat_map(|(_, f)| f.categories.clone()).collect();
        cats.sort();
        cats.dedup();
        let alert = Alert {
            key: format!("log:ip:{ip}"),
            level: if high {
                Level::Critical
            } else {
                Level::Warning
            },
            source: "logs",
            summary: format!(
                "{} attack findings from {ip} within {window}s, categories {cats:?}",
                q.len()
            ),
            evidence: q
                .iter()
                .rev()
                .take(MAX_EVIDENCE)
                .map(|(_, f)| format!("status={} {}", f.status, f.request))
                .collect(),
        };
        q.clear();
        Some(alert)
    }

    /// Forget IPs with no recent findings.
    pub fn gc(&mut self, now: u64) {
        let window = self.window_secs;
        self.per_ip
            .retain(|_, q| q.back().is_some_and(|(t, _)| t + window > now));
    }
}

/// Alert for a flagged process.
#[must_use]
pub fn proc_alert(p: &SuspiciousProcess) -> Alert {
    let critical = p
        .flags
        .iter()
        .any(|f| matches!(f, ProcFlag::ReverseShellPattern | ProcFlag::DeletedBinary));
    Alert {
        key: format!("proc:{}", p.pid),
        level: if critical {
            Level::Critical
        } else {
            Level::Warning
        },
        source: "processes",
        summary: format!("suspicious process pid {} flags {:?}", p.pid, p.flags),
        evidence: vec![format!("exe={}", p.exe), format!("cmdline={}", p.cmdline)],
    }
}

/// Alert for a dangerous-looking SQL statement.
#[must_use]
pub fn db_alert(s: &DbSession, a: &QueryAssessment) -> Alert {
    Alert {
        key: format!("db:pid:{}", s.pid),
        level: if a.score >= 8 {
            Level::Critical
        } else {
            Level::Warning
        },
        source: "database",
        summary: format!(
            "database session pid {} running {} ms, risk score {}/10, flags {:?}",
            s.pid, s.duration_ms, a.score, a.flags
        ),
        evidence: vec![
            format!("role={}", s.role),
            format!("client={}", s.client_addr.as_deref().unwrap_or("-")),
            format!("query={}", s.query.chars().take(500).collect::<String>()),
        ],
    }
}

/// One report per key per cooldown period.
#[derive(Debug)]
pub struct Cooldown {
    secs: u64,
    until: HashMap<String, u64>,
}

impl Cooldown {
    /// New cooldown.
    #[must_use]
    pub fn new(secs: u64) -> Self {
        Self {
            secs,
            until: HashMap::new(),
        }
    }

    /// True (and arms the cooldown) when `key` may be reported now.
    pub fn allow(&mut self, key: &str, now: u64) -> bool {
        if self.until.get(key).is_some_and(|u| *u > now) {
            return false;
        }
        if self.until.len() >= MAX_TRACKED {
            self.until.retain(|_, u| *u > now);
        }
        self.until.insert(key.to_owned(), now + self.secs);
        true
    }
}

/// Rolling one-hour cap on agent runs.
#[derive(Debug)]
pub struct RateLimiter {
    max: u32,
    runs: VecDeque<u64>,
}

impl RateLimiter {
    /// At most `max` runs per rolling hour.
    #[must_use]
    pub fn new(max: u32) -> Self {
        Self {
            max,
            runs: VecDeque::new(),
        }
    }

    /// True (and records a run) when another run is allowed.
    pub fn allow(&mut self, now: u64) -> bool {
        while self.runs.front().is_some_and(|t| t + 3600 <= now) {
            self.runs.pop_front();
        }
        if self.runs.len() as u64 >= u64::from(self.max) {
            return false;
        }
        self.runs.push_back(now);
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn finding(ip: &str, sev: Severity) -> Finding {
        Finding {
            ip: ip.into(),
            categories: vec![Category::SqlInjection],
            score: 3.0,
            severity: sev,
            status: 200,
            request: "GET /login".into(),
        }
    }

    #[test]
    fn window_threshold_and_high_severity() {
        let mut c = LogCorrelator::new(60, 3, Severity::Medium);
        assert!(c.feed(finding("203.0.113.9", Severity::Low), 0).is_none());
        assert!(
            c.feed(finding("203.0.113.9", Severity::Medium), 0)
                .is_none()
        );
        assert!(
            c.feed(finding("203.0.113.9", Severity::Medium), 10)
                .is_none()
        );
        // First one fell out of the window.
        assert!(
            c.feed(finding("203.0.113.9", Severity::Medium), 65)
                .is_none()
        );
        let a = c
            .feed(finding("203.0.113.9", Severity::Medium), 66)
            .unwrap();
        assert_eq!(a.key, "log:ip:203.0.113.9");
        assert_eq!(a.level, Level::Warning);
        let h = c.feed(finding("198.51.100.1", Severity::High), 80).unwrap();
        assert_eq!(h.level, Level::Critical);
        // Garbage IPs never become keys.
        assert!(c.feed(finding("../../x", Severity::High), 80).is_none());
        c.gc(500);
        assert!(c.per_ip.is_empty());
    }

    #[test]
    fn cooldown_and_rate_limit() {
        let mut cd = Cooldown::new(100);
        assert!(cd.allow("k", 0));
        assert!(!cd.allow("k", 99));
        assert!(cd.allow("other", 99));
        assert!(cd.allow("k", 100));
        let mut rl = RateLimiter::new(2);
        assert!(rl.allow(0));
        assert!(rl.allow(10));
        assert!(!rl.allow(20));
        assert!(rl.allow(3600));
    }

    #[test]
    fn process_and_db_alerts_are_levelled() {
        let p = SuspiciousProcess {
            pid: 7,
            exe: "/tmp/x".into(),
            cmdline: "bash -i".into(),
            flags: vec![ProcFlag::ReverseShellPattern],
        };
        assert_eq!(proc_alert(&p).level, Level::Critical);
        let s = DbSession {
            pid: 42,
            role: "app".into(),
            client_addr: None,
            duration_ms: 9000,
            query: "select pg_sleep(10)".into(),
        };
        let a = skill_database::assess_query(&s.query);
        let al = db_alert(&s, &a);
        assert_eq!(al.key, "db:pid:42");
    }
}
