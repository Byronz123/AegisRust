//! False-positive guard: look at traffic evidence before blocking.

use serde::Deserialize;

/// Evidence the agent gathered about one source address.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct TrafficStats {
    /// Requests seen in the observation window.
    pub requests: u64,
    /// Requests that ended in 2xx/3xx.
    pub successful: u64,
    /// Distinct authenticated users seen from this address.
    pub distinct_users: u32,
    /// Requests that hit attack signatures (SQLi, traversal, ...).
    pub attack_signature_hits: u64,
}

/// Verdict of the guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockAssessment {
    /// Evidence supports a block.
    Proceed,
    /// Evidence says the source is probably legitimate; reason attached.
    Refuse(String),
}

/// Decide whether the evidence justifies blocking.
///
/// Rules, in order:
/// 1. No evidence of attack signatures and few requests: refuse (noise).
/// 2. Many distinct users: probably shared NAT (office, campus). Refuse
///    unless attack signatures dominate traffic.
/// 3. Attack hits are a tiny fraction of otherwise healthy traffic: refuse.
#[must_use]
pub fn assess_block(s: &TrafficStats) -> BlockAssessment {
    if s.attack_signature_hits == 0 && s.requests < 100 {
        return BlockAssessment::Refuse("no attack signatures and low volume".into());
    }
    let attack_ratio = ratio(s.attack_signature_hits, s.requests);
    let ok_ratio = ratio(s.successful, s.requests);

    if s.distinct_users >= 5 && attack_ratio < 0.5 {
        return BlockAssessment::Refuse(format!(
            "{} distinct users share this address (likely NAT)",
            s.distinct_users
        ));
    }
    if attack_ratio < 0.05 && ok_ratio > 0.9 {
        return BlockAssessment::Refuse(
            "attack hits are under 5% of otherwise healthy traffic".into(),
        );
    }
    BlockAssessment::Proceed
}

#[allow(clippy::cast_precision_loss)]
fn ratio(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(req: u64, ok: u64, users: u32, hits: u64) -> TrafficStats {
        TrafficStats {
            requests: req,
            successful: ok,
            distinct_users: users,
            attack_signature_hits: hits,
        }
    }

    #[test]
    fn blocks_clear_attacker() {
        assert_eq!(assess_block(&st(500, 10, 0, 450)), BlockAssessment::Proceed);
    }

    #[test]
    fn spares_shared_nat() {
        assert!(matches!(
            assess_block(&st(2000, 1900, 40, 30)),
            BlockAssessment::Refuse(_)
        ));
    }

    #[test]
    fn spares_quiet_source_without_signatures() {
        assert!(matches!(
            assess_block(&st(20, 20, 0, 0)),
            BlockAssessment::Refuse(_)
        ));
    }

    #[test]
    fn spares_healthy_client_with_stray_hit() {
        assert!(matches!(
            assess_block(&st(1000, 980, 1, 3)),
            BlockAssessment::Refuse(_)
        ));
    }

    #[test]
    fn nat_with_dominant_attack_still_blocked() {
        assert_eq!(
            assess_block(&st(1000, 100, 10, 800)),
            BlockAssessment::Proceed
        );
    }

    #[test]
    fn zero_requests_is_safe() {
        assert!(matches!(
            assess_block(&st(0, 0, 0, 0)),
            BlockAssessment::Refuse(_)
        ));
    }
}
