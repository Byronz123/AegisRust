//! JWT revocation (deny list) behind a store trait.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use core_guardrails::{
    ActionReport, ActionRequest, ActionStatus, Clock, Decision, PolicyEngine, RiskTier, SkillError,
    SystemClock,
};

/// Deny-list backend. Production uses Redis or the app's own cache.
pub trait RevocationStore: Send + Sync {
    /// Deny `jti` for `ttl_secs` (should match the token's remaining life).
    fn revoke(
        &self,
        jti: &str,
        ttl_secs: u64,
    ) -> impl std::future::Future<Output = Result<(), SkillError>> + Send;
    /// Is `jti` currently denied?
    fn is_revoked(
        &self,
        jti: &str,
    ) -> impl std::future::Future<Output = Result<bool, SkillError>> + Send;
}

/// Process-local store. Good for tests, single node apps and as reference.
#[derive(Debug, Clone)]
pub struct InMemoryRevocations {
    inner: Arc<Mutex<HashMap<String, u64>>>,
    clock: Arc<dyn Clock>,
}

impl Default for InMemoryRevocations {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }
}

impl InMemoryRevocations {
    /// Use a custom clock.
    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Arc::default(),
            clock,
        }
    }
}

impl RevocationStore for InMemoryRevocations {
    async fn revoke(&self, jti: &str, ttl_secs: u64) -> Result<(), SkillError> {
        let now = self.clock.now_unix();
        let mut map = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, exp| *exp > now);
        map.insert(jti.to_owned(), now.saturating_add(ttl_secs));
        Ok(())
    }

    async fn is_revoked(&self, jti: &str) -> Result<bool, SkillError> {
        let now = self.clock.now_unix();
        let map = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(map.get(jti).is_some_and(|exp| *exp > now))
    }
}

fn valid_jti(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Application layer skill.
#[derive(Debug)]
pub struct AppSkill<S> {
    policy: PolicyEngine,
    store: S,
}

impl<S: RevocationStore> AppSkill<S> {
    /// Create the skill.
    pub fn new(policy: PolicyEngine, store: S) -> Self {
        Self { policy, store }
    }

    /// Revoke one token by `jti`. Narrowest possible action first.
    pub async fn revoke_jwt(
        &self,
        jti: &str,
        reason: &str,
        ttl_secs: u64,
        approval_token: Option<&str>,
    ) -> Result<ActionReport, SkillError> {
        if !valid_jti(jti) {
            return Err(SkillError::InvalidInput(
                "jti must be 1..=128 chars of [A-Za-z0-9._-]".into(),
            ));
        }
        let decision = self.policy.evaluate(&ActionRequest {
            action: "app_revoke_jwt_session",
            target: jti,
            risk: RiskTier::Medium,
            ttl_secs,
            approval_token,
        })?;
        let reason =
            core_guardrails::sanitize_untrusted_telemetry(reason, "reason", 120).spans_redacted;
        match decision {
            Decision::DryRun { ttl_secs, .. } => Ok(ActionReport {
                status: ActionStatus::DryRunSimulated,
                layer: "app-api",
                action: "app_revoke_jwt_session",
                target: jti.to_owned(),
                ttl_secs: Some(ttl_secs),
                detail: format!(
                    "[SIMULATION] would deny jti {jti} for {ttl_secs}s (injection spans in reason: {reason})"
                ),
            }),
            Decision::Execute { ttl_secs } => {
                self.store.revoke(jti, ttl_secs).await?;
                Ok(ActionReport {
                    status: ActionStatus::Executed,
                    layer: "app-api",
                    action: "app_revoke_jwt_session",
                    target: jti.to_owned(),
                    ttl_secs: Some(ttl_secs),
                    detail: format!("jti {jti} denied for {ttl_secs}s"),
                })
            }
        }
    }

    /// Check a token against the deny list (read only).
    pub async fn is_revoked(&self, jti: &str) -> Result<bool, SkillError> {
        if !valid_jti(jti) {
            return Err(SkillError::InvalidInput("invalid jti".into()));
        }
        self.store.is_revoked(jti).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use core_guardrails::{ManualClock, PolicyConfig};

    use super::*;

    fn skill(dry: bool) -> (AppSkill<InMemoryRevocations>, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new(5_000));
        let cfg = PolicyConfig {
            dry_run: dry,
            ..PolicyConfig::default()
        };
        let policy = PolicyEngine::with_clock(cfg, clock.clone()).unwrap();
        (
            AppSkill::new(policy, InMemoryRevocations::with_clock(clock.clone())),
            clock,
        )
    }

    #[tokio::test]
    async fn dry_run_does_not_revoke() {
        let (s, _) = skill(true);
        let r = s.revoke_jwt("abc-123", "hijack", 600, None).await.unwrap();
        assert_eq!(r.status, ActionStatus::DryRunSimulated);
        assert!(!s.is_revoked("abc-123").await.unwrap());
    }

    #[tokio::test]
    async fn live_revokes_then_expires() {
        let (s, clock) = skill(false);
        s.revoke_jwt("abc-123", "hijack", 600, None).await.unwrap();
        assert!(s.is_revoked("abc-123").await.unwrap());
        assert!(!s.is_revoked("other").await.unwrap());
        clock.advance(601);
        assert!(!s.is_revoked("abc-123").await.unwrap());
    }

    #[tokio::test]
    async fn rejects_bad_jti() {
        let (s, _) = skill(false);
        for bad in ["", "a b", "a;b", "../x", &"x".repeat(129)] {
            assert!(s.revoke_jwt(bad, "r", 60, None).await.is_err(), "{bad}");
        }
    }
}
