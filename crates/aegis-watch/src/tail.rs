//! Rotation-aware log tailer. Remembers the byte offset and inode; starts
//! from the beginning of a file again when it was rotated or truncated.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Bytes read per poll and file, so a flood cannot stall the loop.
const MAX_READ_PER_POLL: u64 = 8 * 1024 * 1024;
/// Longer lines are cut (attackers control line length).
const MAX_LINE: usize = 16 * 1024;

/// Follows one file.
#[derive(Debug)]
pub struct LogTailer {
    path: PathBuf,
    offset: u64,
    ino: Option<u64>,
    partial: Vec<u8>,
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // Option so non-unix can return None
fn inode(m: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(m.ino())
}

#[cfg(not(unix))]
fn inode(_m: &fs::Metadata) -> Option<u64> {
    None
}

impl LogTailer {
    /// Start at the end of the file, or at the beginning with `from_start`.
    /// A file that does not exist yet is read from its start once it appears.
    #[must_use]
    pub fn new(path: PathBuf, from_start: bool) -> Self {
        let (offset, ino) = match fs::metadata(&path) {
            Ok(m) => (if from_start { 0 } else { m.len() }, inode(&m)),
            Err(_) => (0, None),
        };
        Self {
            path,
            offset,
            ino,
            partial: Vec::new(),
        }
    }

    /// Followed path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Complete new lines since the last poll.
    pub fn poll(&mut self) -> io::Result<Vec<String>> {
        let meta = match fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        let ino = inode(&meta);
        if ino != self.ino || meta.len() < self.offset {
            // Rotated (new inode) or truncated (copytruncate): start over.
            self.offset = 0;
            self.partial.clear();
            self.ino = ino;
        }
        if meta.len() == self.offset {
            return Ok(Vec::new());
        }
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(self.offset))?;
        let mut buf = Vec::new();
        f.take(MAX_READ_PER_POLL).read_to_end(&mut buf)?;
        self.offset += buf.len() as u64;

        let mut data = std::mem::take(&mut self.partial);
        data.extend_from_slice(&buf);
        let mut lines = Vec::new();
        let mut start = 0;
        for (i, b) in data.iter().enumerate() {
            if *b == b'\n' {
                let raw = &data[start..i];
                let raw = &raw[..raw.len().min(MAX_LINE)];
                let line = String::from_utf8_lossy(raw);
                let line = line.trim_end_matches('\r');
                if !line.is_empty() {
                    lines.push(line.to_owned());
                }
                start = i + 1;
            }
        }
        let rest = &data[start..];
        self.partial = rest[..rest.len().min(MAX_LINE)].to_vec();
        Ok(lines)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "aegis-tail-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d.join("access.log")
    }

    fn append(p: &Path, s: &str) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .unwrap();
        f.write_all(s.as_bytes()).unwrap();
    }

    #[test]
    fn starts_at_end_and_keeps_partial_lines() {
        let p = tmp("end");
        append(&p, "old line\n");
        let mut t = LogTailer::new(p.clone(), false);
        assert_eq!(t.poll().unwrap().len(), 0);
        append(&p, "a\nb");
        assert_eq!(t.poll().unwrap(), vec!["a"]);
        append(&p, "c\r\n\n");
        assert_eq!(t.poll().unwrap(), vec!["bc"]);
        let mut t2 = LogTailer::new(p, true);
        assert_eq!(t2.poll().unwrap(), vec!["old line", "a", "bc"]);
    }

    #[test]
    fn follows_rotation_truncation_and_late_files() {
        let p = tmp("rot");
        let mut t = LogTailer::new(p.clone(), false);
        assert_eq!(t.poll().unwrap().len(), 0);
        append(&p, "first\n");
        assert_eq!(t.poll().unwrap(), vec!["first"]);
        // Rotation: rename away, create a new file.
        fs::rename(&p, p.with_extension("1")).unwrap();
        append(&p, "after-rotate-long-line\n");
        assert_eq!(t.poll().unwrap(), vec!["after-rotate-long-line"]);
        // copytruncate.
        fs::write(&p, "").unwrap();
        append(&p, "x\n");
        assert_eq!(t.poll().unwrap(), vec!["x"]);
    }

    #[test]
    fn huge_lines_are_cut() {
        let p = tmp("huge");
        let mut t = LogTailer::new(p.clone(), true);
        append(&p, &format!("{}\n", "z".repeat(100_000)));
        let l = t.poll().unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].len(), MAX_LINE);
    }
}
