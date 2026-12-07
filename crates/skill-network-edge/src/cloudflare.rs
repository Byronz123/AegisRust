//! Cloudflare WAF request builder.
//!
//! Only builds the HTTP request. Sending it is left to the host application
//! so credentials never enter this crate. Cloudflare IP access rules have no
//! native TTL, so the expiry is written in `notes` and the caller must
//! schedule the delete call.

use core_guardrails::SkillError;
use ipnet::IpNet;
use serde::Serialize;
use serde_json::{Value, json};

/// A ready-to-send request description.
#[derive(Debug, Clone, Serialize)]
pub struct CloudflareRequest {
    /// HTTP method.
    pub method: &'static str,
    /// Absolute URL.
    pub url: String,
    /// JSON body.
    pub body: Value,
}

fn valid_zone(zone_id: &str) -> bool {
    zone_id.len() == 32 && zone_id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Build a "block this IP/CIDR" access rule request for a zone.
pub fn build_block_request(
    zone_id: &str,
    net: IpNet,
    expires_unix: u64,
    reason: &str,
) -> Result<CloudflareRequest, SkillError> {
    if !valid_zone(zone_id) {
        return Err(SkillError::InvalidInput(
            "zone_id must be 32 hex chars".into(),
        ));
    }
    let (target, value) = if net.prefix_len() == net.max_prefix_len() {
        ("ip", net.addr().to_string())
    } else {
        match net {
            IpNet::V4(_) => ("ip_range", net.to_string()),
            IpNet::V6(_) => ("ip6", net.to_string()),
        }
    };
    let notes = format!(
        "{} expires_unix={expires_unix}",
        crate::nft::safe_comment(reason)
    );
    Ok(CloudflareRequest {
        method: "POST",
        url: format!(
            "https://api.cloudflare.com/client/v4/zones/{zone_id}/firewall/access_rules/rules"
        ),
        body: json!({"mode": "block", "configuration": {"target": target, "value": value}, "notes": notes}),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ZONE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn builds_ip_rule() {
        let r = build_block_request(
            ZONE,
            "203.0.113.5/32".parse().unwrap(),
            1_800_000_000,
            "sqli",
        )
        .unwrap();
        assert_eq!(r.method, "POST");
        assert!(r.url.ends_with("/firewall/access_rules/rules"));
        assert_eq!(r.body["configuration"]["target"], "ip");
        assert!(
            r.body["notes"]
                .as_str()
                .unwrap()
                .contains("expires_unix=1800000000")
        );
    }

    #[test]
    fn builds_range_rule_and_rejects_bad_zone() {
        let r = build_block_request(ZONE, "198.51.100.0/24".parse().unwrap(), 1, "x").unwrap();
        assert_eq!(r.body["configuration"]["target"], "ip_range");
        assert!(build_block_request("../../evil", "1.2.3.4/32".parse().unwrap(), 1, "x").is_err());
    }
}
