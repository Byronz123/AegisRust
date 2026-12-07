//! Operational memory: incidents, indicators and lessons learned.
//!
//! This is how the agent "learns" without retraining a model: every incident,
//! piece of evidence, outcome and lesson is written to the hash-chained
//! [`Journal`] and replayed into an index on start.
//!
//! Anti-poisoning rule: the agent may only make the memory **stricter**
//! (record incidents, confirm attacks, add lessons). Anything that makes the
//! system more lenient, such as marking an indicator as a false positive, can
//! only be recorded with a human approval token. An attacker who talks the
//! agent into "this IP is fine" therefore cannot whitelist itself.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use unicode_normalization::UnicodeNormalization;

use crate::error::GuardrailError;
use crate::journal::{Journal, JournalEntry};

const MAX_TEXT: usize = 2000;
const MAX_TITLE: usize = 200;
const MAX_INDICATORS: usize = 20;
const MAX_EVIDENCE: usize = 100;

/// Severity the agent assigns when opening an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    /// Noise or reconnaissance.
    Low,
    /// Active attempt.
    Medium,
    /// Likely or confirmed compromise.
    High,
    /// Ongoing damage.
    Critical,
}

/// How the agent closes an incident. There is deliberately no
/// `false_positive` here: only a human can lower trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentOutcome {
    /// Evidence confirms malicious activity.
    Confirmed,
    /// Not enough evidence either way.
    Inconclusive,
}

/// One piece of evidence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    /// When it was recorded.
    pub ts: u64,
    /// Tool or source that produced it.
    pub source: String,
    /// Agent's summary (may quote attacker text: treat as untrusted).
    pub summary: String,
}

/// An incident as remembered.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    /// Identifier.
    pub id: String,
    /// Short title.
    pub title: String,
    /// Severity.
    pub severity: IncidentSeverity,
    /// `open` or `closed`.
    pub status: String,
    /// Opened at.
    pub opened_at: u64,
    /// Closed at.
    pub closed_at: Option<u64>,
    /// Normalised indicator keys.
    pub indicators: Vec<String>,
    /// Evidence trail.
    pub evidence: Vec<Evidence>,
    /// Outcome when closed.
    pub outcome: Option<AgentOutcome>,
    /// Lessons learned.
    pub lessons: String,
}

/// What is known about one indicator.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndicatorStats {
    /// First time it appeared in an incident.
    pub first_seen: u64,
    /// Last time it appeared.
    pub last_seen: u64,
    /// Incidents that mention it.
    pub incident_ids: Vec<String>,
    /// Incidents closed as confirmed.
    pub confirmed: u32,
    /// Human false-positive verdicts.
    pub human_false_positive: u32,
    /// Human notes attached to false-positive verdicts.
    pub human_notes: Vec<String>,
}

/// Lookup answer, including advice derived from history.
#[derive(Debug, Clone, Serialize)]
pub struct IndicatorView {
    /// Normalised key.
    pub key: String,
    /// Known history (`None` = never seen).
    pub history: Option<IndicatorStats>,
    /// Suggested TTL for a block: doubles for each confirmed incident.
    pub suggested_ttl_secs: u64,
    /// A human said this was a false positive: do not act without a human.
    pub requires_human: bool,
    /// Short advice for the agent.
    pub advice: Vec<String>,
}

#[derive(Debug, Default)]
struct Index {
    incidents: BTreeMap<String, Incident>,
    indicators: HashMap<String, IndicatorStats>,
}

fn clip(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(max)
        .collect()
}

fn bad(msg: impl Into<String>) -> GuardrailError {
    GuardrailError::InvalidRequest(msg.into())
}

/// Normalise an indicator to `kind:value`. Equal things get equal keys
/// (`::ffff:1.2.3.4` and `1.2.3.4`, `ＰＯＳＴＧＲＥＳ` and `postgres`).
pub fn indicator_key(kind: &str, value: &str) -> Result<String, GuardrailError> {
    let v = value.trim();
    let plain = |v: &str, max: usize, extra: &[char]| {
        !v.is_empty()
            && v.len() <= max
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
    };
    match kind {
        "ip" => v
            .parse::<IpAddr>()
            .map(|ip| format!("ip:{}", ip.to_canonical()))
            .map_err(|_| bad("not an IP address")),
        "cidr" => v
            .parse::<IpNet>()
            .map(|n| format!("cidr:{}", n.trunc()))
            .map_err(|_| bad("not a CIDR")),
        "identity" => {
            let n: String = v.nfkc().collect::<String>().to_lowercase();
            if plain(&n, 63, &['_', '-', '.']) {
                Ok(format!("identity:{n}"))
            } else {
                Err(bad("identity must be 1..=63 chars of [a-z0-9_.-]"))
            }
        }
        "jti" if plain(v, 128, &['_', '-', '.']) => Ok(format!("jti:{v}")),
        "workload" if plain(v, 253, &['_', '-', '.', '/', ':']) => Ok(format!("workload:{v}")),
        "hash" if v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()) => {
            Ok(format!("hash:{}", v.to_ascii_lowercase()))
        }
        "jti" | "workload" | "hash" => Err(bad(format!("invalid {kind} value"))),
        _ => Err(bad(
            "kind must be ip, cidr, identity, jti, workload or hash",
        )),
    }
}

fn apply(idx: &mut Index, e: &JournalEntry) {
    let d = &e.data;
    match e.kind.as_str() {
        "incident_opened" => {
            let Ok(mut inc) = serde_json::from_value::<Incident>(d.clone()) else {
                return;
            };
            inc.opened_at = e.ts;
            for key in &inc.indicators {
                let s = idx.indicators.entry(key.clone()).or_default();
                if s.first_seen == 0 {
                    s.first_seen = e.ts;
                }
                s.last_seen = e.ts;
                if !s.incident_ids.contains(&inc.id) {
                    s.incident_ids.push(inc.id.clone());
                }
            }
            idx.incidents.insert(inc.id.clone(), inc);
        }
        "incident_evidence" => {
            let (Some(id), Ok(ev)) = (
                d["id"].as_str(),
                serde_json::from_value::<Evidence>(d["evidence"].clone()),
            ) else {
                return;
            };
            if let Some(inc) = idx.incidents.get_mut(id) {
                let mut ev = ev;
                ev.ts = e.ts;
                inc.evidence.push(ev);
            }
        }
        "incident_closed" => {
            let (Some(id), Ok(outcome)) = (
                d["id"].as_str(),
                serde_json::from_value::<AgentOutcome>(d["outcome"].clone()),
            ) else {
                return;
            };
            if let Some(inc) = idx.incidents.get_mut(id) {
                inc.status = "closed".into();
                inc.closed_at = Some(e.ts);
                inc.outcome = Some(outcome);
                d["lessons"]
                    .as_str()
                    .unwrap_or_default()
                    .clone_into(&mut inc.lessons);
                if outcome == AgentOutcome::Confirmed {
                    for key in &inc.indicators {
                        idx.indicators.entry(key.clone()).or_default().confirmed += 1;
                    }
                }
            }
        }
        "human_false_positive" => {
            if let Some(key) = d["key"].as_str() {
                let s = idx.indicators.entry(key.to_owned()).or_default();
                s.human_false_positive += 1;
                s.human_notes
                    .push(d["note"].as_str().unwrap_or_default().to_owned());
                if s.first_seen == 0 {
                    s.first_seen = e.ts;
                }
                s.last_seen = e.ts;
            }
        }
        _ => {}
    }
}

/// Memory store bound to a journal.
#[derive(Debug, Clone)]
pub struct Intel {
    journal: Arc<Journal>,
    idx: Arc<Mutex<Index>>,
    base_ttl: u64,
    max_ttl: u64,
}

impl Intel {
    /// Rebuild memory from `past` journal entries.
    #[must_use]
    pub fn new(journal: Arc<Journal>, past: &[JournalEntry], base_ttl: u64, max_ttl: u64) -> Self {
        let mut idx = Index::default();
        for e in past {
            apply(&mut idx, e);
        }
        Self {
            journal,
            idx: Arc::new(Mutex::new(idx)),
            base_ttl: base_ttl.max(1),
            max_ttl: max_ttl.max(1),
        }
    }

    fn record(&self, kind: &str, data: Value) -> Result<(), GuardrailError> {
        let e = self.journal.append(kind, data)?;
        apply(
            &mut self.idx.lock().unwrap_or_else(PoisonError::into_inner),
            &e,
        );
        Ok(())
    }

    /// Open an incident. `indicators` are `(kind, value)` pairs.
    pub fn open_incident(
        &self,
        title: &str,
        severity: IncidentSeverity,
        indicators: &[(String, String)],
    ) -> Result<String, GuardrailError> {
        if title.trim().is_empty() {
            return Err(bad("title is empty"));
        }
        if indicators.len() > MAX_INDICATORS {
            return Err(bad(format!("at most {MAX_INDICATORS} indicators")));
        }
        let mut keys = Vec::new();
        for (k, v) in indicators {
            let key = indicator_key(k, v)?;
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        let inc = Incident {
            id: id.clone(),
            title: clip(title, MAX_TITLE),
            severity,
            status: "open".into(),
            opened_at: 0,
            closed_at: None,
            indicators: keys,
            evidence: Vec::new(),
            outcome: None,
            lessons: String::new(),
        };
        let data =
            serde_json::to_value(&inc).map_err(|e| GuardrailError::Journal(e.to_string()))?;
        self.record("incident_opened", data)?;
        Ok(id)
    }

    fn open_incident_exists(&self, id: &str) -> Result<(), GuardrailError> {
        let idx = self.idx.lock().unwrap_or_else(PoisonError::into_inner);
        match idx.incidents.get(id) {
            None => Err(bad("unknown incident id")),
            Some(i) if i.status != "open" => Err(bad("incident is closed")),
            Some(i) if i.evidence.len() >= MAX_EVIDENCE => Err(bad("evidence limit reached")),
            Some(_) => Ok(()),
        }
    }

    /// Attach evidence to an open incident.
    pub fn add_evidence(
        &self,
        id: &str,
        source: &str,
        summary: &str,
    ) -> Result<(), GuardrailError> {
        self.open_incident_exists(id)?;
        if summary.trim().is_empty() {
            return Err(bad("summary is empty"));
        }
        let ev = Evidence {
            ts: 0,
            source: clip(source, 64),
            summary: clip(summary, MAX_TEXT),
        };
        self.record("incident_evidence", json!({"id": id, "evidence": ev}))
    }

    /// Close an incident with an outcome and lessons learned.
    pub fn close_incident(
        &self,
        id: &str,
        outcome: AgentOutcome,
        lessons: &str,
    ) -> Result<(), GuardrailError> {
        {
            let idx = self.idx.lock().unwrap_or_else(PoisonError::into_inner);
            match idx.incidents.get(id) {
                None => return Err(bad("unknown incident id")),
                Some(i) if i.status != "open" => return Err(bad("incident is already closed")),
                Some(i) if outcome == AgentOutcome::Confirmed && i.evidence.len() < 2 => {
                    return Err(bad("confirming needs at least two pieces of evidence"));
                }
                Some(_) => {}
            }
        }
        self.record(
            "incident_closed",
            json!({"id": id, "outcome": outcome, "lessons": clip(lessons, MAX_TEXT)}),
        )
    }

    /// Record a human false-positive verdict. Callers MUST have verified a
    /// human approval token first (see `PolicyEngine::verify_human_approval`).
    pub fn record_human_false_positive(&self, key: &str, note: &str) -> Result<(), GuardrailError> {
        self.record(
            "human_false_positive",
            json!({"key": key, "note": clip(note, 500)}),
        )
    }

    /// What do we know about this indicator?
    pub fn lookup(&self, kind: &str, value: &str) -> Result<IndicatorView, GuardrailError> {
        let key = indicator_key(kind, value)?;
        let history = self
            .idx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .indicators
            .get(&key)
            .cloned();
        let mut advice = Vec::new();
        let (confirmed, fp) = history
            .as_ref()
            .map_or((0, 0), |h| (h.confirmed, h.human_false_positive));
        if fp > 0 {
            advice.push("A human marked this indicator as a false positive. Do not act on it without a human.".into());
        }
        if confirmed > 0 {
            advice.push(format!(
                "Repeat offender: {confirmed} confirmed incident(s). Use the suggested longer TTL."
            ));
        }
        if history.is_none() {
            advice.push(
                "No history. Gather two independent pieces of evidence before acting.".into(),
            );
        }
        let factor = 1u64.checked_shl(confirmed.min(16)).unwrap_or(u64::MAX);
        Ok(IndicatorView {
            key,
            suggested_ttl_secs: self.base_ttl.saturating_mul(factor).min(self.max_ttl),
            requires_human: fp > 0,
            history,
            advice,
        })
    }

    /// Incidents, newest first, optionally only open ones.
    #[must_use]
    pub fn list(&self, only_open: bool, limit: usize) -> Vec<Incident> {
        let idx = self.idx.lock().unwrap_or_else(PoisonError::into_inner);
        let mut v: Vec<Incident> = idx
            .incidents
            .values()
            .filter(|i| !only_open || i.status == "open")
            .cloned()
            .collect();
        v.sort_by_key(|i| std::cmp::Reverse(i.opened_at));
        v.truncate(limit.clamp(1, 100));
        v
    }

    /// Lessons from closed incidents, newest first. Read these at session start.
    #[must_use]
    pub fn lessons(&self, limit: usize) -> Vec<Value> {
        let idx = self.idx.lock().unwrap_or_else(PoisonError::into_inner);
        let mut v: Vec<&Incident> = idx
            .incidents
            .values()
            .filter(|i| !i.lessons.is_empty())
            .collect();
        v.sort_by_key(|i| std::cmp::Reverse(i.closed_at));
        v.into_iter()
            .take(limit.clamp(1, 50))
            .map(|i| json!({"incident": i.id, "title": i.title, "outcome": i.outcome, "lessons": i.lessons}))
            .collect()
    }
}
