//! External anchoring of hash-chained journals.
//!
//! A hash chain detects edited or deleted entries, but not an attacker who
//! cuts off the newest entries or rewrites the whole file consistently. The
//! fix is to keep the head hash somewhere the attacker cannot reach. The
//! watcher periodically verifies each configured journal, sends its head
//! (sequence number and hash) to the notification sinks, where it lives
//! outside this host, and checks that every later read still contains the
//! previously anchored entry unchanged.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use core_guardrails::{JournalEntry, read_journal};

/// Journal kind the watcher writes for each anchor.
pub const ANCHOR_KIND: &str = "journal_anchor";

/// Last anchored position of one journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// Sequence number of the anchored head (0 = empty journal).
    pub seq: u64,
    /// Hash of that entry.
    pub hash: String,
}

/// Result of checking one journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorOutcome {
    /// Chain verifies and still contains the previous anchor.
    Ok {
        /// New head.
        head: Anchor,
    },
    /// The file cannot be read or its chain does not verify.
    Broken {
        /// Why.
        error: String,
    },
    /// The chain verifies but no longer matches the previous anchor:
    /// truncated or rewritten.
    Rewritten {
        /// What differs.
        detail: String,
    },
}

/// Verify `path` against the previous anchor, if any.
#[must_use]
pub fn check(path: &Path, prev: Option<&Anchor>) -> AnchorOutcome {
    let entries = match read_journal(path) {
        Ok(e) => e,
        Err(e) => {
            return AnchorOutcome::Broken {
                error: e.to_string(),
            };
        }
    };
    if let Some(p) = prev
        && p.seq > 0
    {
        let idx = usize::try_from(p.seq - 1).unwrap_or(usize::MAX);
        match entries.get(idx) {
            None => {
                return AnchorOutcome::Rewritten {
                    detail: format!(
                        "journal has {} entries but entry {} was anchored before (truncated)",
                        entries.len(),
                        p.seq
                    ),
                };
            }
            Some(e) if e.hash != p.hash => {
                return AnchorOutcome::Rewritten {
                    detail: format!("entry {} changed since it was anchored (rewritten)", p.seq),
                };
            }
            Some(_) => {}
        }
    }
    AnchorOutcome::Ok {
        head: entries.last().map_or_else(
            || Anchor {
                seq: 0,
                hash: "GENESIS".into(),
            },
            |e| Anchor {
                seq: e.seq,
                hash: e.hash.clone(),
            },
        ),
    }
}

/// Last anchors per journal, rebuilt from the watcher's own journal so a
/// restart cannot be used to forget them.
#[must_use]
pub fn replay(past: &[JournalEntry]) -> HashMap<PathBuf, Anchor> {
    let mut out = HashMap::new();
    for e in past.iter().filter(|e| e.kind == ANCHOR_KIND) {
        if let (Some(p), Some(seq), Some(hash)) = (
            e.data["path"].as_str(),
            e.data["seq"].as_u64(),
            e.data["hash"].as_str(),
        ) {
            out.insert(
                PathBuf::from(p),
                Anchor {
                    seq,
                    hash: hash.to_owned(),
                },
            );
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::sync::Arc;

    use core_guardrails::{Journal, ManualClock};

    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "aegis-anchor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d.join("j.jsonl")
    }

    fn write(path: &Path, n: usize) {
        let clock = Arc::new(ManualClock::new(1));
        let (j, _) = Journal::open(path, clock).unwrap();
        for i in 0..n {
            j.append("x", serde_json::json!({"i": i})).unwrap();
        }
    }

    #[test]
    fn detects_growth_truncation_rewrite_and_corruption() {
        let p = tmp();
        write(&p, 3);
        let AnchorOutcome::Ok { head } = check(&p, None) else {
            panic!("fresh journal must verify")
        };
        assert_eq!(head.seq, 3);
        // Growth is fine.
        write(&p, 2);
        assert!(matches!(check(&p, Some(&head)), AnchorOutcome::Ok { head: h } if h.seq == 5));
        // Truncation: drop the last 4 lines. The remaining chain still verifies.
        let text = std::fs::read_to_string(&p).unwrap();
        let first: Vec<&str> = text.lines().take(1).collect();
        std::fs::write(&p, format!("{}\n", first.join("\n"))).unwrap();
        assert!(matches!(
            check(&p, Some(&head)),
            AnchorOutcome::Rewritten { .. }
        ));
        // Consistent rewrite: a brand-new valid chain of the same length.
        std::fs::remove_file(&p).unwrap();
        let clock = Arc::new(ManualClock::new(99));
        let (j, _) = Journal::open(&p, clock).unwrap();
        for _ in 0..3 {
            j.append("forged", serde_json::json!({})).unwrap();
        }
        assert!(matches!(
            check(&p, Some(&head)),
            AnchorOutcome::Rewritten { .. }
        ));
        // Corruption.
        std::fs::write(&p, "{not json\n").unwrap();
        assert!(matches!(check(&p, None), AnchorOutcome::Broken { .. }));
    }

    #[test]
    fn replay_keeps_latest_anchor_per_path() {
        let clock = Arc::new(ManualClock::new(1));
        let j = Journal::in_memory(clock);
        let past = vec![
            j.append(
                ANCHOR_KIND,
                serde_json::json!({"path": "/a", "seq": 1, "hash": "h1"}),
            )
            .unwrap(),
            j.append(
                ANCHOR_KIND,
                serde_json::json!({"path": "/a", "seq": 4, "hash": "h4"}),
            )
            .unwrap(),
            j.append(ANCHOR_KIND, serde_json::json!({"path": "/b"}))
                .unwrap(),
        ];
        let m = replay(&past);
        assert_eq!(m.len(), 1);
        assert_eq!(m[Path::new("/a")].seq, 4);
    }
}
