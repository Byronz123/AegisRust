//! # skill-network-edge
//!
//! Temporary, reversible perimeter mitigations. Every block carries a TTL
//! enforced by the backend itself (nftables set timeout), so a crashed agent
//! can never leave a permanent block behind.
//!
//! Backends are reached through [`EdgeExecutor`]. No shell is ever spawned:
//! nftables receives a JSON document on stdin.
#![forbid(unsafe_code)]

pub mod assess;
pub mod cloudflare;
pub mod nft;

use core_guardrails::{
    ActionReport, ActionRequest, ActionStatus, Decision, PolicyEngine, RiskTier, SkillError,
};
use ipnet::IpNet;
use std::net::IpAddr;

pub use assess::{BlockAssessment, TrafficStats, assess_block};

/// Backend able to apply and list temporary blocks.
pub trait EdgeExecutor: Send + Sync {
    /// Add `ip` to the blocklist for `ttl_secs`.
    fn block(
        &self,
        net: IpNet,
        ttl_secs: u64,
        comment: &str,
    ) -> impl std::future::Future<Output = Result<(), SkillError>> + Send;

    /// Current blocked entries as text lines (already safe, no attacker text).
    fn list(&self) -> impl std::future::Future<Output = Result<Vec<String>, SkillError>> + Send;
}

/// Edge skill bound to a policy and a backend.
#[derive(Debug)]
pub struct EdgeSkill<E> {
    policy: PolicyEngine,
    exec: E,
}

impl<E: EdgeExecutor> EdgeSkill<E> {
    /// Create the skill.
    pub fn new(policy: PolicyEngine, exec: E) -> Self {
        Self { policy, exec }
    }

    /// Block one IP temporarily.
    ///
    /// `stats` is optional traffic evidence used to avoid blocking a shared
    /// NAT or a mostly-legitimate client.
    pub async fn block_ip_temporary(
        &self,
        ip: IpAddr,
        ttl_secs: u64,
        reason: &str,
        stats: Option<&TrafficStats>,
        approval_token: Option<&str>,
    ) -> Result<ActionReport, SkillError> {
        self.policy.check_ip_allowed(ip)?;
        if let Some(stats) = stats
            && let BlockAssessment::Refuse(why) = assess_block(stats)
        {
            return Err(SkillError::InvalidInput(format!(
                "false-positive guard refused block: {why}"
            )));
        }
        let target = ip.to_canonical().to_string();
        let decision = self.policy.evaluate(&ActionRequest {
            action: "edge_block_ip_temporary",
            target: &target,
            risk: RiskTier::Low,
            ttl_secs,
            approval_token,
        })?;
        self.apply(
            decision,
            IpNet::from(ip.to_canonical()),
            &target,
            "edge_block_ip_temporary",
            reason,
        )
        .await
    }

    /// Block a whole subnet. Always high risk and size limited.
    pub async fn block_subnet_temporary(
        &self,
        net: IpNet,
        ttl_secs: u64,
        reason: &str,
        approval_token: Option<&str>,
    ) -> Result<ActionReport, SkillError> {
        let min_prefix = match net {
            IpNet::V4(_) => 16,
            IpNet::V6(_) => 48,
        };
        if net.prefix_len() < min_prefix {
            return Err(SkillError::InvalidInput(format!(
                "subnet too broad: prefix must be /{min_prefix} or longer"
            )));
        }
        let net = net.trunc();
        self.policy.check_cidr_allowed(net)?;
        let target = net.to_string();
        let decision = self.policy.evaluate(&ActionRequest {
            action: "edge_block_subnet_temporary",
            target: &target,
            risk: RiskTier::High,
            ttl_secs,
            approval_token,
        })?;
        self.apply(
            decision,
            net,
            &target,
            "edge_block_subnet_temporary",
            reason,
        )
        .await
    }

    /// List current blocks. Read only.
    pub async fn list_active_blocks(&self) -> Result<Vec<String>, SkillError> {
        self.exec.list().await
    }

    async fn apply(
        &self,
        decision: Decision,
        net: IpNet,
        target: &str,
        action: &'static str,
        reason: &str,
    ) -> Result<ActionReport, SkillError> {
        let comment = nft::safe_comment(reason);
        match decision {
            Decision::DryRun { ttl_secs, .. } => Ok(ActionReport {
                status: ActionStatus::DryRunSimulated,
                layer: "network-edge",
                action,
                target: target.to_owned(),
                ttl_secs: Some(ttl_secs),
                detail: format!("[SIMULATION] would block {net} for {ttl_secs}s: {comment}"),
            }),
            Decision::Execute { ttl_secs } => {
                self.exec.block(net, ttl_secs, &comment).await?;
                Ok(ActionReport {
                    status: ActionStatus::Executed,
                    layer: "network-edge",
                    action,
                    target: target.to_owned(),
                    ttl_secs: Some(ttl_secs),
                    detail: format!("blocked {net} for {ttl_secs}s (auto-expiry)"),
                })
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::{Arc, Mutex};

    use core_guardrails::{PolicyConfig, Secret};

    use super::*;

    #[derive(Debug, Default, Clone)]
    struct Fake(Arc<Mutex<Vec<(String, u64)>>>);

    impl EdgeExecutor for Fake {
        async fn block(&self, net: IpNet, ttl: u64, _c: &str) -> Result<(), SkillError> {
            self.0.lock().unwrap().push((net.to_string(), ttl));
            Ok(())
        }
        async fn list(&self) -> Result<Vec<String>, SkillError> {
            Ok(vec![])
        }
    }

    fn skill(dry: bool) -> (EdgeSkill<Fake>, Fake) {
        let cfg = PolicyConfig {
            dry_run: dry,
            hitl_secret: Some(Secret::new("0123456789abcdef0123456789abcdef-xx")),
            ..PolicyConfig::default()
        };
        let f = Fake::default();
        (
            EdgeSkill::new(PolicyEngine::new(cfg).unwrap(), f.clone()),
            f,
        )
    }

    #[tokio::test]
    async fn dry_run_never_touches_backend() {
        let (s, f) = skill(true);
        let r = s
            .block_ip_temporary("203.0.113.5".parse().unwrap(), 300, "sqli", None, None)
            .await
            .unwrap();
        assert_eq!(r.status, ActionStatus::DryRunSimulated);
        assert!(f.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn live_block_reaches_backend_with_clamped_ttl() {
        let (s, f) = skill(false);
        let r = s
            .block_ip_temporary("203.0.113.5".parse().unwrap(), 999_999, "sqli", None, None)
            .await
            .unwrap();
        assert_eq!(r.status, ActionStatus::Executed);
        assert_eq!(f.0.lock().unwrap()[0], ("203.0.113.5/32".to_owned(), 3600));
    }

    #[tokio::test]
    async fn protected_and_mapped_addresses_are_refused() {
        let (s, f) = skill(false);
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "::ffff:127.0.0.1",
            "169.254.169.254",
        ] {
            assert!(
                s.block_ip_temporary(ip.parse().unwrap(), 300, "x", None, None)
                    .await
                    .is_err(),
                "{ip}"
            );
        }
        assert!(f.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn false_positive_guard_refuses_shared_nat() {
        let (s, f) = skill(false);
        let nat = TrafficStats {
            requests: 2000,
            successful: 1900,
            distinct_users: 40,
            attack_signature_hits: 10,
        };
        assert!(
            s.block_ip_temporary("203.0.113.5".parse().unwrap(), 300, "x", Some(&nat), None)
                .await
                .is_err()
        );
        assert!(f.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn subnet_needs_token_live_and_is_size_limited() {
        let (s, f) = skill(false);
        let net: IpNet = "198.51.100.0/24".parse().unwrap();
        assert!(s.block_subnet_temporary(net, 300, "x", None).await.is_err());
        assert!(
            s.block_subnet_temporary("198.0.0.0/8".parse().unwrap(), 300, "x", None)
                .await
                .is_err()
        );
        let tok = s
            .policy
            .issue_approval_token("edge_block_subnet_temporary", "198.51.100.0/24", 300)
            .unwrap();
        let r = s
            .block_subnet_temporary(net, 300, "x", Some(&tok))
            .await
            .unwrap();
        assert_eq!(r.status, ActionStatus::Executed);
        assert_eq!(f.0.lock().unwrap().len(), 1);
    }
}
