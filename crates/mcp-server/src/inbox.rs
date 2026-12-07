//! File-based approval inbox shared by the server and `aegis-approve`.
//!
//! Flow: the agent calls `guardrails_request_approval`, the server creates a
//! random request id and notifies humans. A human runs
//! `aegis-approve --request-id <id> --inbox <dir> ...`, which writes the token
//! to `<dir>/<id>.token` (mode 0600, atomic rename). The agent then calls
//! `guardrails_check_approval`, which reads and deletes the file.
//!
//! A forged file is useless: tokens are HMAC-signed with a secret the agent
//! never sees, bound to one action and target, single use and short lived.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Largest token file accepted. Real tokens are ~120 bytes.
const MAX_TOKEN_BYTES: u64 = 512;

/// Fresh random request id: 32 lowercase hex characters.
#[must_use]
pub fn new_request_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// True for ids produced by [`new_request_id`]. Anything else could be a
/// path traversal attempt and is refused.
#[must_use]
pub fn valid_request_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn token_path(dir: &Path, id: &str) -> io::Result<PathBuf> {
    if valid_request_id(id) {
        Ok(dir.join(format!("{id}.token")))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "request id must be 32 lowercase hex characters",
        ))
    }
}

/// Create the inbox directory, private to the owner.
pub fn ensure_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "approval inbox must be a real directory, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Deliver a token atomically (temp file + rename), readable by owner only.
#[allow(dead_code)] // used by aegis-approve; the server only reads
pub fn write_token(dir: &Path, id: &str, token: &str) -> io::Result<PathBuf> {
    let path = token_path(dir, id)?;
    let tmp = dir.join(format!(".{id}.{}.tmp", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let res = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(token.trim().as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &path)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res.map(|()| path)
}

/// Read and delete a delivered token. `Ok(None)` means still pending.
pub fn take_token(dir: &Path, id: &str) -> io::Result<Option<String>> {
    let path = token_path(dir, id)?;
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.is_file() || meta.len() > MAX_TOKEN_BYTES {
        let _ = fs::remove_file(&path);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "token file is not a small regular file; discarded",
        ));
    }
    let mut s = String::new();
    fs::File::open(&path)?
        .take(MAX_TOKEN_BYTES)
        .read_to_string(&mut s)?;
    fs::remove_file(&path)?;
    let t = s.trim().to_owned();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "token file has unexpected content; discarded",
        ));
    }
    Ok(Some(t))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aegis-inbox-{name}-{}", new_request_id()));
        ensure_dir(&d).unwrap();
        d
    }

    #[test]
    fn ids_are_strict() {
        let id = new_request_id();
        assert!(valid_request_id(&id));
        assert!(!valid_request_id("../../etc/passwd"));
        assert!(!valid_request_id(&id.to_uppercase()));
        assert!(!valid_request_id(&format!("{id}0")));
        assert!(!valid_request_id(""));
    }

    #[test]
    fn round_trip_is_single_use_and_private() {
        let d = tmpdir("rt");
        let id = new_request_id();
        assert_eq!(take_token(&d, &id).unwrap(), None);
        let p = write_token(&d, &id, "v1.1.2.3\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(take_token(&d, &id).unwrap().as_deref(), Some("v1.1.2.3"));
        assert_eq!(take_token(&d, &id).unwrap(), None);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn refuses_traversal_symlinks_and_junk() {
        let d = tmpdir("bad");
        assert!(write_token(&d, "../x", "t").is_err());
        assert!(take_token(&d, "../x").is_err());
        let id = new_request_id();
        fs::write(d.join(format!("{id}.token")), "a".repeat(4096)).unwrap();
        assert!(take_token(&d, &id).is_err());
        assert!(!d.join(format!("{id}.token")).exists());
        #[cfg(unix)]
        {
            let id2 = new_request_id();
            std::os::unix::fs::symlink("/etc/hostname", d.join(format!("{id2}.token"))).unwrap();
            assert!(take_token(&d, &id2).is_err());
        }
        let id3 = new_request_id();
        fs::write(d.join(format!("{id3}.token")), "tok en\u{7}").unwrap();
        assert!(take_token(&d, &id3).is_err());
        fs::remove_dir_all(d).unwrap();
    }
}
