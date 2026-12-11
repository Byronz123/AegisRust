//! nftables backend using the libnftables JSON interface.
//!
//! The only process spawned is `nft -j -f -` with a JSON document on stdin,
//! so attacker controlled text can never reach a shell or an argument list.

use std::net::IpAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use core_guardrails::SkillError;
use ipnet::IpNet;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::OnceCell;

use crate::EdgeExecutor;

/// nftables table owned by AegisRust.
pub const TABLE: &str = "aegis";
/// IPv4 set name.
pub const SET_V4: &str = "blocklist_v4";
/// IPv6 set name.
pub const SET_V6: &str = "blocklist_v6";

/// Reduce free text to a short, inert nft comment.
#[must_use]
pub fn safe_comment(reason: &str) -> String {
    let s: String = reason
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.' | ':') {
                c
            } else {
                '_'
            }
        })
        .take(100)
        .collect();
    format!("aegis:{s}")
}

fn set_for(net: &IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => SET_V4,
        IpNet::V6(_) => SET_V6,
    }
}

/// JSON that creates the table, interval+timeout sets and drop chain.
/// Idempotent: nft treats re-adding identical objects as success.
#[must_use]
pub fn bootstrap_json() -> Value {
    let set = |name: &str, ty: &str| {
        json!({"add": {"set": {
            "family": "inet", "table": TABLE, "name": name,
            "type": ty, "flags": ["interval", "timeout"]
        }}})
    };
    let drop_rule = |proto: &str, set: &str| {
        json!({"add": {"rule": {
            "family": "inet", "table": TABLE, "chain": "input",
            "expr": [
                {"match": {"op": "==",
                    "left": {"payload": {"protocol": proto, "field": "saddr"}},
                    "right": format!("@{set}")}},
                {"counter": null},
                {"drop": null}
            ]
        }}})
    };
    json!({"nftables": [
        {"add": {"table": {"family": "inet", "name": TABLE}}},
        set(SET_V4, "ipv4_addr"),
        set(SET_V6, "ipv6_addr"),
        {"add": {"chain": {
            "family": "inet", "table": TABLE, "name": "input",
            "type": "filter", "hook": "input", "prio": -10, "policy": "accept"
        }}},
        drop_rule("ip", SET_V4),
        drop_rule("ip6", SET_V6)
    ]})
}

/// JSON adding one element with a kernel-enforced timeout.
#[must_use]
pub fn add_element_json(net: IpNet, ttl_secs: u64, comment: &str) -> Value {
    let val = if net.prefix_len() == net.max_prefix_len() {
        json!(net.addr().to_string())
    } else {
        json!({"prefix": {"addr": net.network().to_string(), "len": net.prefix_len()}})
    };
    json!({"nftables": [{"add": {"element": {
        "family": "inet", "table": TABLE, "name": set_for(&net),
        "elem": [{"elem": {"val": val, "timeout": ttl_secs, "comment": comment}}]
    }}}]})
}

/// Pull printable entries out of `nft -j list set` output.
#[must_use]
pub fn parse_set_listing(doc: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(items) = doc.get("nftables").and_then(Value::as_array) else {
        return out;
    };
    for item in items {
        let Some(elems) = item.pointer("/set/elem").and_then(Value::as_array) else {
            continue;
        };
        for e in elems {
            let body = e.get("elem").unwrap_or(e);
            let val = body.get("val").unwrap_or(body);
            let text = match val {
                Value::String(s) => s.clone(),
                other => other
                    .pointer("/prefix")
                    .and_then(|p| Some(format!("{}/{}", p.get("addr")?.as_str()?, p.get("len")?)))
                    .unwrap_or_default(),
            };
            if text.parse::<IpAddr>().is_ok() || text.parse::<IpNet>().is_ok() {
                let left = body.get("expires").and_then(Value::as_u64);
                out.push(match left {
                    Some(s) => format!("{text} expires_in={s}s"),
                    None => text,
                });
            }
        }
    }
    out
}

/// Executes against the local kernel through the `nft` binary.
#[derive(Debug, Clone)]
pub struct NftExecutor {
    binary: String,
    timeout: Duration,
    /// Set once the table is known to exist (checked or created).
    ready: Arc<OnceCell<()>>,
}

impl Default for NftExecutor {
    fn default() -> Self {
        Self {
            binary: "nft".into(),
            timeout: Duration::from_secs(10),
            ready: Arc::default(),
        }
    }
}

impl NftExecutor {
    /// Use a specific `nft` binary path.
    #[must_use]
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            ..Self::default()
        }
    }

    /// Make sure the table, sets and drop rules exist. Creates them only
    /// when the table is missing, so restarts never duplicate the drop rules
    /// and existing blocks are kept. Runs once per executor. Needs CAP_NET_ADMIN.
    pub async fn bootstrap(&self) -> Result<(), SkillError> {
        self.ready
            .get_or_try_init(|| async {
                if self
                    .run(&["-j", "list", "table", "inet", TABLE], None)
                    .await
                    .is_ok()
                {
                    return Ok(());
                }
                self.run(&["-j", "-f", "-"], Some(&bootstrap_json().to_string()))
                    .await
                    .map(|_| ())
            })
            .await
            .copied()
    }

    async fn run(&self, args: &[&str], stdin: Option<&str>) -> Result<String, SkillError> {
        let mut child = Command::new(&self.binary)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| SkillError::Backend(format!("cannot start nft: {e}")))?;
        if let Some(mut pipe) = child.stdin.take() {
            if let Some(data) = stdin {
                pipe.write_all(data.as_bytes())
                    .await
                    .map_err(|e| SkillError::Backend(format!("nft stdin: {e}")))?;
            }
            drop(pipe);
        }
        let out = tokio::time::timeout(self.timeout, child.wait_with_output())
            .await
            .map_err(|_| SkillError::Backend("nft timed out".into()))?
            .map_err(|e| SkillError::Backend(format!("nft wait: {e}")))?;
        if !out.status.success() {
            let err: String = String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(300)
                .collect();
            return Err(SkillError::Backend(format!("nft failed: {err}")));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

impl EdgeExecutor for NftExecutor {
    async fn block(&self, net: IpNet, ttl_secs: u64, comment: &str) -> Result<(), SkillError> {
        self.bootstrap().await?;
        let doc = add_element_json(net, ttl_secs, comment).to_string();
        self.run(&["-j", "-f", "-"], Some(&doc)).await.map(|_| ())
    }

    async fn list(&self) -> Result<Vec<String>, SkillError> {
        self.bootstrap().await?;
        let mut all = Vec::new();
        for set in [SET_V4, SET_V6] {
            let raw = self
                .run(&["-j", "list", "set", "inet", TABLE, set], None)
                .await?;
            let doc: Value = serde_json::from_str(&raw)
                .map_err(|e| SkillError::Backend(format!("nft json: {e}")))?;
            all.extend(parse_set_listing(&doc));
        }
        Ok(all)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn comment_is_inert_and_bounded() {
        let c = safe_comment("x\"; flush ruleset; #\n`id`$(rm)");
        assert!(c.starts_with("aegis:"));
        assert!(!c.contains(['"', ';', '`', '$', '\n', '(']));
        assert!(safe_comment(&"a".repeat(1000)).len() <= 106);
    }

    #[test]
    fn single_ip_element_has_timeout() {
        let v = add_element_json("203.0.113.5/32".parse().unwrap(), 300, "aegis:t");
        assert_eq!(v.pointer("/nftables/0/add/element/name").unwrap(), SET_V4);
        assert_eq!(
            v.pointer("/nftables/0/add/element/elem/0/elem/val")
                .unwrap(),
            "203.0.113.5"
        );
        assert_eq!(
            v.pointer("/nftables/0/add/element/elem/0/elem/timeout")
                .unwrap(),
            300
        );
    }

    #[test]
    fn subnet_and_v6_use_prefix_and_right_set() {
        let v = add_element_json(
            "198.51.100.77/24".parse::<IpNet>().unwrap().trunc(),
            60,
            "c",
        );
        assert_eq!(
            v.pointer("/nftables/0/add/element/elem/0/elem/val/prefix/addr")
                .unwrap(),
            "198.51.100.0"
        );
        assert_eq!(
            v.pointer("/nftables/0/add/element/elem/0/elem/val/prefix/len")
                .unwrap(),
            24
        );
        let v6 = add_element_json("2001:db8::1/128".parse().unwrap(), 60, "c");
        assert_eq!(v6.pointer("/nftables/0/add/element/name").unwrap(), SET_V6);
    }

    #[test]
    fn bootstrap_creates_table_sets_chain_rules() {
        let v = bootstrap_json();
        let arr = v.get("nftables").unwrap().as_array().unwrap();
        assert_eq!(arr.len(), 6);
        assert!(v.to_string().contains("\"timeout\""));
    }

    #[test]
    fn parses_listing() {
        let doc = json!({"nftables": [{"metainfo": {}}, {"set": {"name": SET_V4, "elem": [
            {"elem": {"val": "203.0.113.5", "expires": 120}},
            {"elem": {"val": {"prefix": {"addr": "198.51.100.0", "len": 24}}}},
            {"elem": {"val": "not-an-ip"}}
        ]}}]});
        let out = parse_set_listing(&doc);
        assert_eq!(out, vec!["203.0.113.5 expires_in=120s", "198.51.100.0/24"]);
        assert_eq!(parse_set_listing(&json!({})).len(), 0);
    }
}
