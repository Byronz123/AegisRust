//! Real kernel test. Needs CAP_NET_ADMIN, so it is `#[ignore]` by default.
//! Run it safely in a throw-away network namespace:
//!
//! ```text
//! unshare -Urn cargo test -p skill-network-edge --test nft_live -- --ignored
//! ```
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core_guardrails::{PolicyConfig, PolicyEngine};
use skill_network_edge::{EdgeExecutor, EdgeSkill, nft::NftExecutor};

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
async fn blocks_with_kernel_timeout_and_lists() {
    // No explicit bootstrap: the first block must create the table itself
    // (this is how the server uses the executor on a fresh host).
    let nft = NftExecutor::default();

    let cfg = PolicyConfig {
        dry_run: false,
        ..PolicyConfig::default()
    };
    let skill = EdgeSkill::new(PolicyEngine::new(cfg).unwrap(), nft.clone());

    let r = skill
        .block_ip_temporary("203.0.113.5".parse().unwrap(), 120, "live test", None, None)
        .await
        .unwrap();
    assert_eq!(format!("{:?}", r.status), "Executed");
    skill
        .block_subnet_temporary("198.51.100.0/24".parse().unwrap(), 120, "live test", None)
        .await
        .expect_err("subnet needs a token when live");
    nft.block("2001:db8::/48".parse().unwrap(), 60, "aegis:v6")
        .await
        .unwrap();

    let list = nft.list().await.unwrap();
    assert!(
        list.iter()
            .any(|l| l.starts_with("203.0.113.5") && l.contains("expires_in=")),
        "{list:?}"
    );
    assert!(list.iter().any(|l| l.starts_with("2001:db8::")), "{list:?}");

    // A restarted server (new executor) must not duplicate the drop rules
    // or lose existing blocks.
    let again = NftExecutor::default();
    again.bootstrap().await.unwrap();
    let out = std::process::Command::new("nft")
        .args(["-j", "list", "chain", "inet", "aegis", "input"])
        .output()
        .unwrap();
    let rules = String::from_utf8_lossy(&out.stdout)
        .matches("\"rule\"")
        .count();
    assert_eq!(rules, 2, "one drop rule per address family");
    assert!(
        again
            .list()
            .await
            .unwrap()
            .iter()
            .any(|l| l.starts_with("203.0.113.5"))
    );
}
