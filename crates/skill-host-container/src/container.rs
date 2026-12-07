//! Non-destructive workload quarantine.
//!
//! Docker: disconnect every network (container keeps running, memory and
//! filesystem stay available for forensics). Kubernetes: label the pod and
//! apply a deny-all `NetworkPolicy` that selects only that label.
//! Both are reversible and neither kills anything.

use std::process::Stdio;
use std::time::Duration;

use core_guardrails::{
    ActionReport, ActionRequest, ActionStatus, Decision, PolicyEngine, RiskTier, SkillError,
};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// Label that marks a quarantined pod.
pub const QUARANTINE_LABEL: &str = "aegis-quarantine";

/// What to isolate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Workload {
    /// Docker container id or name.
    Docker(String),
    /// Kubernetes pod.
    Pod {
        /// Namespace.
        namespace: String,
        /// Pod name.
        name: String,
    },
}

impl Workload {
    fn target(&self) -> String {
        match self {
            Self::Docker(id) => format!("docker:{id}"),
            Self::Pod { namespace, name } => format!("k8s:{namespace}/{name}"),
        }
    }
}

/// Docker names/ids: `[A-Za-z0-9][A-Za-z0-9_.-]{0,127}`.
#[must_use]
pub fn valid_docker_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// Kubernetes DNS-1123 subdomain (<= 253) used for pod and namespace names.
#[must_use]
pub fn valid_k8s_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 253
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'.'))
        && b.first().is_some_and(|c| !c.is_ascii_uppercase())
}

/// Deny-all ingress and egress policy selecting only quarantined pods.
#[must_use]
pub fn deny_all_policy(namespace: &str) -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "aegis-quarantine-deny-all", "namespace": namespace},
        "spec": {
            "podSelector": {"matchLabels": {QUARANTINE_LABEL: "true"}},
            "policyTypes": ["Ingress", "Egress"]
        }
    })
}

/// Backend that actually isolates workloads.
pub trait ContainerRuntime: Send + Sync {
    /// Disconnect all networks of a container. Returns the networks removed.
    fn quarantine_docker(
        &self,
        id: &str,
    ) -> impl std::future::Future<Output = Result<Vec<String>, SkillError>> + Send;
    /// Label a pod and ensure the deny-all policy exists.
    fn quarantine_pod(
        &self,
        namespace: &str,
        name: &str,
    ) -> impl std::future::Future<Output = Result<(), SkillError>> + Send;
}

/// Runtime using the `docker` and `kubectl` CLIs. Arguments are passed as an
/// argv vector, never through a shell, and every name is validated first.
#[derive(Debug, Clone)]
pub struct CliRuntime {
    docker: String,
    kubectl: String,
    timeout: Duration,
}

impl Default for CliRuntime {
    fn default() -> Self {
        Self {
            docker: "docker".into(),
            kubectl: "kubectl".into(),
            timeout: Duration::from_secs(20),
        }
    }
}

impl CliRuntime {
    async fn run(
        &self,
        bin: &str,
        args: &[&str],
        stdin: Option<&str>,
    ) -> Result<String, SkillError> {
        let mut child = Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| SkillError::Backend(format!("cannot start {bin}: {e}")))?;
        if let Some(mut pipe) = child.stdin.take() {
            if let Some(data) = stdin {
                pipe.write_all(data.as_bytes())
                    .await
                    .map_err(|e| SkillError::Backend(e.to_string()))?;
            }
            drop(pipe);
        }
        let out = tokio::time::timeout(self.timeout, child.wait_with_output())
            .await
            .map_err(|_| SkillError::Backend(format!("{bin} timed out")))?
            .map_err(|e| SkillError::Backend(e.to_string()))?;
        if !out.status.success() {
            let err: String = String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(300)
                .collect();
            return Err(SkillError::Backend(format!("{bin} failed: {err}")));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

impl ContainerRuntime for CliRuntime {
    async fn quarantine_docker(&self, id: &str) -> Result<Vec<String>, SkillError> {
        if !valid_docker_name(id) {
            return Err(SkillError::InvalidInput("invalid container id".into()));
        }
        let raw = self
            .run(
                &self.docker,
                &[
                    "inspect",
                    "--format",
                    "{{json .NetworkSettings.Networks}}",
                    id,
                ],
                None,
            )
            .await?;
        let nets: Value = serde_json::from_str(raw.trim())
            .map_err(|e| SkillError::Backend(format!("inspect json: {e}")))?;
        let names: Vec<String> = nets
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let mut done = Vec::new();
        for n in names {
            if !valid_docker_name(&n) {
                return Err(SkillError::Backend(format!(
                    "refusing unusual network name '{}'",
                    n.chars().take(40).collect::<String>()
                )));
            }
            self.run(&self.docker, &["network", "disconnect", &n, id], None)
                .await?;
            done.push(n);
        }
        Ok(done)
    }

    async fn quarantine_pod(&self, namespace: &str, name: &str) -> Result<(), SkillError> {
        if !valid_k8s_name(namespace) || !valid_k8s_name(name) {
            return Err(SkillError::InvalidInput(
                "invalid namespace or pod name".into(),
            ));
        }
        // Policy first, label second: the pod is never labelled without a policy to match.
        self.run(
            &self.kubectl,
            &["apply", "-f", "-"],
            Some(&deny_all_policy(namespace).to_string()),
        )
        .await?;
        let label = format!("{QUARANTINE_LABEL}=true");
        self.run(
            &self.kubectl,
            &["label", "pod", name, "-n", namespace, &label, "--overwrite"],
            None,
        )
        .await?;
        Ok(())
    }
}

/// Container skill.
#[derive(Debug)]
pub struct ContainerSkill<R> {
    policy: PolicyEngine,
    runtime: R,
}

impl<R: ContainerRuntime> ContainerSkill<R> {
    /// Create the skill.
    pub fn new(policy: PolicyEngine, runtime: R) -> Self {
        Self { policy, runtime }
    }

    /// Isolate a workload from the network. High risk: needs a token when live.
    pub async fn quarantine(
        &self,
        w: &Workload,
        approval_token: Option<&str>,
    ) -> Result<ActionReport, SkillError> {
        match w {
            Workload::Docker(id) if !valid_docker_name(id) => {
                return Err(SkillError::InvalidInput("invalid container id".into()));
            }
            Workload::Pod { namespace, name } => {
                if !valid_k8s_name(namespace) || !valid_k8s_name(name) {
                    return Err(SkillError::InvalidInput(
                        "invalid namespace or pod name".into(),
                    ));
                }
                self.policy.check_identity_allowed(namespace)?; // kube-system etc.
            }
            Workload::Docker(_) => {}
        }
        let target = w.target();
        let decision = self.policy.evaluate(&ActionRequest {
            action: "container_quarantine_workload",
            target: &target,
            risk: RiskTier::High,
            ttl_secs: 0,
            approval_token,
        })?;
        match decision {
            Decision::DryRun { .. } => Ok(ActionReport {
                status: ActionStatus::DryRunSimulated,
                layer: "host-container",
                action: "container_quarantine_workload",
                target,
                ttl_secs: None,
                detail: "[SIMULATION] would cut all network access; workload keeps running for forensics".into(),
            }),
            Decision::Execute { .. } => {
                let detail = match w {
                    Workload::Docker(id) => {
                        let nets = self.runtime.quarantine_docker(id).await?;
                        format!("disconnected networks {nets:?}; restore with: docker network connect <net> {id}")
                    }
                    Workload::Pod { namespace, name } => {
                        self.runtime.quarantine_pod(namespace, name).await?;
                        format!("labelled {QUARANTINE_LABEL}=true; restore with: kubectl label pod {name} -n {namespace} {QUARANTINE_LABEL}-")
                    }
                };
                Ok(ActionReport {
                    status: ActionStatus::Executed,
                    layer: "host-container",
                    action: "container_quarantine_workload",
                    target,
                    ttl_secs: None,
                    detail,
                })
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::{Arc, Mutex};

    use core_guardrails::{PolicyConfig, Secret};

    use super::*;

    #[derive(Debug, Default, Clone)]
    struct Fake(Arc<Mutex<Vec<String>>>);
    impl ContainerRuntime for Fake {
        async fn quarantine_docker(&self, id: &str) -> Result<Vec<String>, SkillError> {
            self.0.lock().unwrap().push(format!("docker {id}"));
            Ok(vec!["bridge".into()])
        }
        async fn quarantine_pod(&self, ns: &str, n: &str) -> Result<(), SkillError> {
            self.0.lock().unwrap().push(format!("pod {ns}/{n}"));
            Ok(())
        }
    }

    fn skill(dry: bool) -> (ContainerSkill<Fake>, Fake) {
        let cfg = PolicyConfig {
            dry_run: dry,
            hitl_secret: Some(Secret::new("0123456789abcdef0123456789abcdef-xx")),
            ..PolicyConfig::default()
        };
        let f = Fake::default();
        (
            ContainerSkill::new(PolicyEngine::new(cfg).unwrap(), f.clone()),
            f,
        )
    }

    #[test]
    fn name_validation() {
        for ok in ["web-1", "a", "my_app.v2", "3f2a9c"] {
            assert!(valid_docker_name(ok), "{ok}");
        }
        for bad in ["", "-rm", "a b", "a;b", "$(id)", "a/b", &"a".repeat(129)] {
            assert!(!valid_docker_name(bad), "{bad}");
        }
        assert!(valid_k8s_name("payments-7d9f"));
        for bad in ["", "Pod", "-a", "a-", "a_b", "a b", "../x"] {
            assert!(!valid_k8s_name(bad), "{bad}");
        }
    }

    #[test]
    fn policy_selects_only_labelled_pods_and_denies_both_directions() {
        let p = deny_all_policy("shop");
        assert_eq!(
            p["spec"]["podSelector"]["matchLabels"][QUARANTINE_LABEL],
            "true"
        );
        assert_eq!(p["spec"]["policyTypes"], json!(["Ingress", "Egress"]));
        assert!(p["spec"].get("ingress").is_none() && p["spec"].get("egress").is_none());
    }

    #[tokio::test]
    async fn dry_run_is_inert() {
        let (s, f) = skill(true);
        let r = s
            .quarantine(&Workload::Docker("web-1".into()), None)
            .await
            .unwrap();
        assert_eq!(r.status, ActionStatus::DryRunSimulated);
        assert!(f.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn live_needs_token_bound_to_target() {
        let (s, f) = skill(false);
        let w = Workload::Docker("web-1".into());
        assert!(s.quarantine(&w, None).await.is_err());
        let wrong = s
            .policy
            .issue_approval_token("container_quarantine_workload", "docker:other", 300)
            .unwrap();
        assert!(s.quarantine(&w, Some(&wrong)).await.is_err());
        let ok = s
            .policy
            .issue_approval_token("container_quarantine_workload", "docker:web-1", 300)
            .unwrap();
        let r = s.quarantine(&w, Some(&ok)).await.unwrap();
        assert!(r.detail.contains("docker network connect"));
        assert_eq!(*f.0.lock().unwrap(), vec!["docker web-1"]);
    }

    #[tokio::test]
    async fn protected_namespace_and_bad_names_refused() {
        let (s, f) = skill(false);
        let kube = Workload::Pod {
            namespace: "kube-system".into(),
            name: "coredns-1".into(),
        };
        assert!(s.quarantine(&kube, None).await.is_err());
        assert!(
            s.quarantine(&Workload::Docker("a;rm -rf /".into()), None)
                .await
                .is_err()
        );
        assert!(
            s.quarantine(
                &Workload::Pod {
                    namespace: "x".into(),
                    name: "Bad_Name".into()
                },
                None
            )
            .await
            .is_err()
        );
        assert!(f.0.lock().unwrap().is_empty());
    }
}
