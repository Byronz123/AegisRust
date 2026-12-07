//! Log parsing and bounded, path-confined log reading.

use std::io::SeekFrom;
use std::path::Path;
use std::sync::LazyLock;

use core_guardrails::SkillError;
use regex::Regex;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::detect::{Finding, LogEvent, Severity, analyze_event};

const MAX_READ_BYTES: u64 = 1024 * 1024;
const MAX_LINE_CHARS: usize = 8192;

#[allow(clippy::expect_used)]
static COMBINED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?P<ip>\S+) \S+ \S+ \[[^\]]*\] "(?P<method>[A-Z]+) (?P<uri>\S+)[^"]*" (?P<status>\d{3}) \S+(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?"#,
    )
    .expect("combined log regex")
});

/// Parse a JSON-lines or Apache/Nginx combined log line.
#[must_use]
pub fn parse_line(line: &str) -> Option<LogEvent> {
    let line = line.trim();
    if line.starts_with('{') {
        let mut ev: LogEvent = serde_json::from_str(line).ok()?;
        if ev.query.is_empty()
            && let Some((p, q)) = ev.path.split_once('?')
        {
            ev.query = q.to_owned();
            ev.path = p.to_owned();
        }
        return Some(ev);
    }
    let c = COMBINED.captures(line)?;
    let uri = c.name("uri")?.as_str();
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    Some(LogEvent {
        ip: c.name("ip")?.as_str().to_owned(),
        method: c.name("method")?.as_str().to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        user_agent: c
            .name("ua")
            .map(|m| m.as_str().to_owned())
            .unwrap_or_default(),
        referer: c
            .name("referer")
            .map(|m| m.as_str().to_owned())
            .unwrap_or_default(),
        body: String::new(),
        status: c.name("status")?.as_str().parse().ok()?,
    })
}

/// Result of scanning a log tail.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanResult {
    /// Lines examined.
    pub lines_scanned: usize,
    /// Lines that matched no known format.
    pub unparsed_lines: usize,
    /// Findings at or above the requested severity.
    pub findings: Vec<Finding>,
}

/// Read the last `max_lines` lines of `path` and analyse them.
///
/// `path` must resolve (after symlinks) to a regular file inside `allowed_dir`.
/// This stops an agent from reading `/etc/shadow` through a log tool.
pub async fn read_tail(
    path: &Path,
    allowed_dir: &Path,
    max_lines: usize,
    severity_min: Severity,
) -> Result<ScanResult, SkillError> {
    let io = |e: std::io::Error| SkillError::Backend(format!("log read: {e}"));
    let allowed = tokio::fs::canonicalize(allowed_dir).await.map_err(io)?;
    let resolved = tokio::fs::canonicalize(path).await.map_err(io)?;
    if !resolved.starts_with(&allowed) {
        return Err(SkillError::InvalidInput(
            "log path is outside the allowed log directory".into(),
        ));
    }
    let meta = tokio::fs::metadata(&resolved).await.map_err(io)?;
    if !meta.is_file() {
        return Err(SkillError::InvalidInput(
            "log path is not a regular file".into(),
        ));
    }
    let mut file = tokio::fs::File::open(&resolved).await.map_err(io)?;
    let start = meta.len().saturating_sub(MAX_READ_BYTES);
    file.seek(SeekFrom::Start(start)).await.map_err(io)?;
    let mut buf = Vec::new();
    file.take(MAX_READ_BYTES)
        .read_to_end(&mut buf)
        .await
        .map_err(io)?;

    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // first line is probably cut in half
    }
    let max_lines = max_lines.clamp(1, 2000);
    let tail = &lines[lines.len().saturating_sub(max_lines)..];

    let mut unparsed = 0;
    let mut findings = Vec::new();
    for raw in tail {
        let line: String = raw.chars().take(MAX_LINE_CHARS).collect();
        match parse_line(&line) {
            Some(ev) => {
                if let Some(f) = analyze_event(&ev)
                    && f.severity >= severity_min
                {
                    findings.push(f);
                }
            }
            None => unparsed += 1,
        }
    }
    findings.truncate(200);
    Ok(ScanResult {
        lines_scanned: tail.len(),
        unparsed_lines: unparsed,
        findings,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_combined_format() {
        let l = r#"203.0.113.9 - - [08/Dec/2026:00:00:01 +0000] "GET /a/b?id=1%27 HTTP/1.1" 500 12 "http://r/" "curl/8""#;
        let e = parse_line(l).unwrap();
        assert_eq!(
            (e.ip.as_str(), e.path.as_str(), e.query.as_str(), e.status),
            ("203.0.113.9", "/a/b", "id=1%27", 500)
        );
        assert_eq!(e.user_agent, "curl/8");
    }

    #[test]
    fn parses_json_with_aliases_and_uri_split() {
        let e = parse_line(
            r#"{"remote_addr":"1.2.3.4","request_method":"POST","uri":"/x?y=1","status_code":404}"#,
        )
        .unwrap();
        assert_eq!(
            (e.ip.as_str(), e.path.as_str(), e.query.as_str(), e.status),
            ("1.2.3.4", "/x", "y=1", 404)
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_line("hello world").is_none());
        assert!(parse_line("{not json").is_none());
    }

    #[tokio::test]
    async fn reads_only_inside_allowed_dir() {
        let dir = std::env::temp_dir().join(format!("aegis-logs-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("aegis-outside-{}", std::process::id()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::create_dir_all(&outside).await.unwrap();
        let good = dir.join("access.log");
        let bad = outside.join("secret.log");
        let line = r#"203.0.113.9 - - [d] "GET /p?id=1+union+select+1 HTTP/1.1" 500 1 "-" "ua""#;
        tokio::fs::write(&good, format!("{line}\nnot a log line\n"))
            .await
            .unwrap();
        tokio::fs::write(&bad, line).await.unwrap();

        let r = read_tail(&good, &dir, 100, Severity::Low).await.unwrap();
        assert_eq!(
            (r.lines_scanned, r.unparsed_lines, r.findings.len()),
            (2, 1, 1)
        );

        assert!(read_tail(&bad, &dir, 100, Severity::Low).await.is_err());
        let traversal = dir
            .join("..")
            .join(outside.file_name().unwrap())
            .join("secret.log");
        assert!(
            read_tail(&traversal, &dir, 100, Severity::Low)
                .await
                .is_err()
        );
        assert!(read_tail(&dir, &dir, 100, Severity::Low).await.is_err()); // directory

        let _ = tokio::fs::remove_dir_all(&dir).await;
        let _ = tokio::fs::remove_dir_all(&outside).await;
    }
}
