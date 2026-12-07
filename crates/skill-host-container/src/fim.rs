//! File integrity monitoring.
//!
//! Symlinks are never followed: a link is recorded by its target string, so a
//! symlink swap is detected and cannot be used to read outside the roots.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use core_guardrails::SkillError;
use serde::{Deserialize, Serialize};

const MAX_FILES: usize = 50_000;
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// What we remember about one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    /// BLAKE3 hex of content (or of the link target for symlinks).
    pub hash: String,
    /// Size in bytes.
    pub size: u64,
    /// Unix mode bits.
    pub mode: u32,
    /// Entry is a symlink.
    pub symlink: bool,
}

/// Trusted snapshot of a set of paths.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Baseline {
    /// Canonical path to record.
    pub entries: BTreeMap<String, FileRecord>,
}

/// Differences found by [`Baseline::verify`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct FimReport {
    /// Content, mode or link target changed.
    pub modified: Vec<String>,
    /// Present in the baseline, gone now.
    pub missing: Vec<String>,
    /// New files under the watched paths.
    pub added: Vec<String>,
    /// Files that still match.
    pub verified: usize,
}

impl FimReport {
    /// True when nothing changed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.modified.is_empty() && self.missing.is_empty() && self.added.is_empty()
    }
}

fn io(e: &std::io::Error) -> SkillError {
    SkillError::Backend(format!("fim io: {e}"))
}

fn record(path: &Path) -> Result<Option<FileRecord>, SkillError> {
    let meta = fs::symlink_metadata(path).map_err(|e| io(&e))?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(path).map_err(|e| io(&e))?;
        let s = target.to_string_lossy();
        return Ok(Some(FileRecord {
            hash: blake3::hash(s.as_bytes()).to_hex().to_string(),
            size: s.len() as u64,
            mode: meta.permissions().mode(),
            symlink: true,
        }));
    }
    if !meta.is_file() {
        return Ok(None);
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(SkillError::InvalidInput(format!(
            "{} exceeds {MAX_FILE_BYTES} bytes",
            path.display()
        )));
    }
    let mut f = fs::File::open(path).map_err(|e| io(&e))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| io(&e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some(FileRecord {
        hash: hasher.finalize().to_hex().to_string(),
        size: meta.len(),
        mode: meta.permissions().mode(),
        symlink: false,
    }))
}

/// Resolve `p` and require it to live under one of `roots`.
fn confine(p: &Path, roots: &[PathBuf]) -> Result<PathBuf, SkillError> {
    let canon = fs::canonicalize(p).map_err(|e| io(&e))?;
    let ok = roots
        .iter()
        .filter_map(|r| fs::canonicalize(r).ok())
        .any(|r| canon.starts_with(&r));
    if ok {
        Ok(canon)
    } else {
        Err(SkillError::InvalidInput(format!(
            "{} is outside the allowed FIM roots",
            p.display()
        )))
    }
}

fn collect(
    roots_in: &[PathBuf],
    allowed: &[PathBuf],
) -> Result<BTreeMap<String, FileRecord>, SkillError> {
    let mut out = BTreeMap::new();
    let mut stack: Vec<PathBuf> = Vec::new();
    for p in roots_in {
        stack.push(confine(p, allowed)?);
    }
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).map_err(|e| io(&e))?;
        if meta.is_dir() {
            for entry in fs::read_dir(&path).map_err(|e| io(&e))? {
                stack.push(entry.map_err(|e| io(&e))?.path());
            }
        } else if let Some(r) = record(&path)? {
            if out.len() >= MAX_FILES {
                return Err(SkillError::InvalidInput(format!(
                    "more than {MAX_FILES} files; narrow the watch paths"
                )));
            }
            out.insert(path.to_string_lossy().into_owned(), r);
        }
    }
    Ok(out)
}

impl Baseline {
    /// Hash everything under `watch` (each must be inside `allowed`).
    pub fn build(watch: &[PathBuf], allowed: &[PathBuf]) -> Result<Self, SkillError> {
        Ok(Self {
            entries: collect(watch, allowed)?,
        })
    }

    /// Compare the current state of `watch` with this baseline.
    pub fn verify(&self, watch: &[PathBuf], allowed: &[PathBuf]) -> Result<FimReport, SkillError> {
        let now = collect(watch, allowed)?;
        let mut rep = FimReport::default();
        for (path, old) in &self.entries {
            match now.get(path) {
                Some(cur) if cur == old => rep.verified += 1,
                Some(_) => rep.modified.push(path.clone()),
                None => rep.missing.push(path.clone()),
            }
        }
        for path in now.keys() {
            if !self.entries.contains_key(path) {
                rep.added.push(path.clone());
            }
        }
        Ok(rep)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("aegis-fim-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(fs::canonicalize(p).unwrap())
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn detects_modify_missing_added_and_mode() {
        let t = Tmp::new("diff");
        fs::write(t.0.join("a"), "one").unwrap();
        fs::write(t.0.join("b"), "two").unwrap();
        fs::write(t.0.join("c"), "three").unwrap();
        let roots = vec![t.0.clone()];
        let base = Baseline::build(&roots, &roots).unwrap();
        assert!(base.verify(&roots, &roots).unwrap().is_clean());

        fs::write(t.0.join("a"), "ONE").unwrap();
        fs::remove_file(t.0.join("b")).unwrap();
        fs::write(t.0.join("d"), "new").unwrap();
        fs::set_permissions(t.0.join("c"), fs::Permissions::from_mode(0o777)).unwrap();

        let rep = base.verify(&roots, &roots).unwrap();
        assert_eq!(rep.modified.len(), 2); // a (content) + c (mode)
        assert_eq!(rep.missing.len(), 1);
        assert_eq!(rep.added.len(), 1);
        assert_eq!(rep.verified, 0);
    }

    #[test]
    fn rejects_paths_outside_allowed_roots() {
        let t = Tmp::new("conf");
        let other = Tmp::new("other");
        fs::write(other.0.join("x"), "x").unwrap();
        assert!(
            Baseline::build(std::slice::from_ref(&other.0), std::slice::from_ref(&t.0)).is_err()
        );
        // traversal through ..
        let sneaky = t.0.join("..").join(other.0.file_name().unwrap());
        assert!(Baseline::build(&[sneaky], std::slice::from_ref(&t.0)).is_err());
    }

    #[test]
    fn symlink_is_not_followed_and_swap_is_detected() {
        let t = Tmp::new("sym");
        let outside = Tmp::new("sym-out");
        fs::write(outside.0.join("secret"), "s3cret").unwrap();
        fs::write(t.0.join("real"), "ok").unwrap();
        symlink(t.0.join("real"), t.0.join("link")).unwrap();
        let roots = vec![t.0.clone()];
        let base = Baseline::build(&roots, &roots).unwrap();
        assert!(base.entries[&t.0.join("link").to_string_lossy().into_owned()].symlink);

        fs::remove_file(t.0.join("link")).unwrap();
        symlink(outside.0.join("secret"), t.0.join("link")).unwrap();
        let rep = base.verify(&roots, &roots).unwrap();
        assert_eq!(
            rep.modified,
            vec![t.0.join("link").to_string_lossy().into_owned()]
        );
    }
}
