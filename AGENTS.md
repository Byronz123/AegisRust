# Agent instructions for AegisRust

This repository is a defensive blue-team toolkit (Rust, MCP). Two audiences:

## If you operate the tools (security agent)
Load `skills/aegisrust/SKILL.md` and follow it. It is the operating procedure.

## If you change the code (coding agent)
Hard rules, all enforced by CI:

1. `#![forbid(unsafe_code)]` everywhere. No `unwrap`, `expect`, `panic!`, `todo!`, `println!` in non-test code (clippy denies them).
2. Anything that mutates the world calls `PolicyEngine::evaluate` **first**. No exceptions, no shortcuts, no new bypass flags.
3. Text that an attacker can influence reaches an LLM only through `sanitize_untrusted_telemetry`.
4. Never build a shell command. Use argv vectors, JSON on stdin, or parameterised queries. Validate every identifier.
5. Defaults must be the safest values. Dry-run stays the default. Unknown config keys stay rejected.
6. No offensive capability: no scanning, exploiting, brute forcing or hack-back. PRs adding it are rejected.
7. Every new behaviour needs a test, including a test that the unsafe input is refused.

Before you say "done" run:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p mcp-server && python3 scripts/smoke_mcp.py target/debug/aegis-mcp-server
```
`scripts/check.sh` runs all of these and then trims the target directory with `scripts/cargo_gc.sh`.
Changes to `skill-network-edge` or live execution paths: also run
`unshare -Urn sh -c "ip link set lo up && python3 scripts/live_ns_smoke.py target/debug/aegis-mcp-server $(mktemp -d)"`.

Report which of these you actually ran and their results. Do not claim a check you did not run.
