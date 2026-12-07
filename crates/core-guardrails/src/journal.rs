//! Tamper-evident, append-only journal (JSON lines, SHA-256 hash chain).
//!
//! Every policy decision, consumed approval token, incident and piece of human
//! feedback is one entry. Each entry hashes the previous one, so editing or
//! deleting a past line breaks verification. The journal is the single source
//! of truth the agent's memory ([`crate::intel`]) is rebuilt from on start.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::clock::Clock;
use crate::error::GuardrailError;

/// `prev` of the first entry.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One journal line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Position, starting at 1.
    pub seq: u64,
    /// Unix seconds.
    pub ts: u64,
    /// Entry type, e.g. `decision`, `incident_opened`.
    pub kind: String,
    /// Payload.
    pub data: Value,
    /// Hash of the previous entry.
    pub prev: String,
    /// Hash of this entry.
    pub hash: String,
}

fn entry_hash(seq: u64, ts: u64, kind: &str, data: &Value, prev: &str) -> String {
    let mut h = Sha256::new();
    h.update(format!("aegis-journal-v1\n{seq}\n{ts}\n{kind}\n{prev}\n").as_bytes());
    h.update(data.to_string().as_bytes());
    hex::encode(h.finalize())
}

/// Check that `entries` form an unbroken chain from [`GENESIS`].
pub fn verify_entries(entries: &[JournalEntry]) -> Result<(), GuardrailError> {
    let mut prev = GENESIS.to_owned();
    for (i, e) in entries.iter().enumerate() {
        let want_seq = i as u64 + 1;
        if e.seq != want_seq {
            return Err(GuardrailError::Journal(format!(
                "entry {want_seq}: sequence is {}",
                e.seq
            )));
        }
        if e.prev != prev {
            return Err(GuardrailError::Journal(format!(
                "entry {want_seq}: broken link to previous entry"
            )));
        }
        if entry_hash(e.seq, e.ts, &e.kind, &e.data, &e.prev) != e.hash {
            return Err(GuardrailError::Journal(format!(
                "entry {want_seq}: content was modified"
            )));
        }
        prev.clone_from(&e.hash);
    }
    Ok(())
}

/// Read and verify a journal file.
pub fn read_journal(path: &Path) -> Result<Vec<JournalEntry>, GuardrailError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(GuardrailError::Journal(format!(
                "open {}: {e}",
                path.display()
            )));
        }
    };
    let mut out = Vec::new();
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|e| GuardrailError::Journal(format!("read: {e}")))?;
        if line.trim().is_empty() {
            continue;
        }
        let e: JournalEntry = serde_json::from_str(&line).map_err(|e| {
            GuardrailError::Journal(format!("line {}: not a journal entry: {e}", i + 1))
        })?;
        out.push(e);
    }
    verify_entries(&out)?;
    Ok(out)
}

#[derive(Debug)]
struct Inner {
    file: Option<File>,
    seq: u64,
    last: String,
}

/// Append-only writer. Cheap to share behind an `Arc`.
#[derive(Debug)]
pub struct Journal {
    inner: Mutex<Inner>,
    clock: Arc<dyn Clock>,
}

impl Journal {
    /// Memory-only journal (nothing survives a restart).
    #[must_use]
    pub fn in_memory(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                file: None,
                seq: 0,
                last: GENESIS.to_owned(),
            }),
            clock,
        }
    }

    /// Open (or create) a file journal. Refuses to start on a broken chain:
    /// a tampered history must be investigated, not silently extended.
    pub fn open(
        path: &Path,
        clock: Arc<dyn Clock>,
    ) -> Result<(Self, Vec<JournalEntry>), GuardrailError> {
        let entries = read_journal(path)?;
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(path)
            .map_err(|e| GuardrailError::Journal(format!("open {}: {e}", path.display())))?;
        let (seq, last) = entries
            .last()
            .map_or((0, GENESIS.to_owned()), |e| (e.seq, e.hash.clone()));
        Ok((
            Self {
                inner: Mutex::new(Inner {
                    file: Some(file),
                    seq,
                    last,
                }),
                clock,
            },
            entries,
        ))
    }

    /// Append one entry and flush it to disk before returning.
    pub fn append(&self, kind: &str, data: Value) -> Result<JournalEntry, GuardrailError> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = inner.seq + 1;
        let ts = self.clock.now_unix();
        let hash = entry_hash(seq, ts, kind, &data, &inner.last);
        let entry = JournalEntry {
            seq,
            ts,
            kind: kind.to_owned(),
            data,
            prev: inner.last.clone(),
            hash,
        };
        if let Some(file) = inner.file.as_mut() {
            let line = serde_json::to_string(&entry)
                .map_err(|e| GuardrailError::Journal(e.to_string()))?;
            file.write_all(line.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .and_then(|()| file.sync_data())
                .map_err(|e| GuardrailError::Journal(format!("write: {e}")))?;
        }
        inner.seq = seq;
        inner.last.clone_from(&entry.hash);
        Ok(entry)
    }

    /// Number of entries written so far.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .seq
    }

    /// True when nothing was written yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Hash of the newest entry (anchor it somewhere else to detect truncation).
    #[must_use]
    pub fn head(&self) -> String {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last
            .clone()
    }
}
