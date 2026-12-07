# AegisRust

A **defensive-only Blue Team toolkit for AI agents**, written in Rust and exposed over the
**Model Context Protocol (MCP)**. No outbound scanning, no exploitation, no hack-back.

The model never holds authority: a deterministic policy engine decides what is allowed,
everything starts in dry-run, and high-risk actions need a token issued by a human.

## What is inside

| Crate | Purpose |
|---|---|
| `core-guardrails` | Policy engine (dry-run default, protected targets, TTL clamp, circuit breaker), single-use HMAC human approval tokens, prompt-injection sanitizer |
| `skill-network-edge` | Temporary IP/subnet blocks via nftables (JSON interface, kernel-enforced timeout), false-positive guard for shared NAT, Cloudflare request builder |
| `skill-app-api` | Detects SQLi, XSS, SSRF, path traversal and command injection in HTTP logs (composite scoring, linear-time regexes), JWT revocation |
| `skill-database` | AST-based SQL risk analysis (`sqlparser`), cancel/terminate sessions, temporary read-only roles (PostgreSQL) |
| `skill-host-container` | File integrity monitoring (BLAKE3), suspicious process detection from `/proc`, Docker/Pod quarantine that keeps the workload alive for forensics |
| `mcp-server` | `aegis-mcp-server` (18 tools; stdio and HTTP with bearer token) and `aegis-approve` (human approval CLI) |
| `skills/aegisrust` | **Skill for AI agents**: operating procedure, hard rules, tool reference, incident playbooks |

## Quick start

```bash
cargo build --release -p mcp-server
python3 scripts/smoke_mcp.py target/release/aegis-mcp-server    # end-to-end check
```

Register it with an agent (Claude Code example):

```bash
claude mcp add aegis -- /path/to/target/release/aegis-mcp-server --config config/policy.example.toml
```

Give the agent its skill: copy `skills/aegisrust/` into the agent's skills directory
(for example `~/.claude/skills/aegisrust/`) or point the agent at `skills/aegisrust/SKILL.md`.

## Safe by default

* Starts in **dry-run**. Going live needs four independent signals: `dry_run = false` in the config,
  the `--live` flag, `AEGIS_CONFIRM_LIVE=I_UNDERSTAND_THE_RISK`, and `AEGIS_HITL_SECRET` (at least 32 bytes).
* High-risk actions need a human-issued token that is bound to one action and one target, expires, and works once:

  ```bash
  AEGIS_HITL_SECRET=... aegis-approve --action db_terminate_session --target pid:4242 --ttl 300
  ```
* Protected targets cannot be touched by the AI: loopback, private ranges, link-local, cloud metadata,
  IPv4-mapped IPv6, critical roles and your own CIDRs.
* All attacker-influenced text passes through the sanitizer and is wrapped in a random-nonce envelope.
* HTTP transport binds to loopback only, requires `AEGIS_HTTP_TOKEN` and validates the `Host` header.
  Put a TLS reverse proxy in front of it.

More: [SECURITY.md](SECURITY.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [lab/README.md](lab/README.md).

## Honest status

Verified: 92 unit tests, a real nftables test inside a network namespace, an MCP stdio smoke test,
HTTP auth checks, `clippy -D warnings` and `cargo audit`.
Verified against real services in the lab (2026-12-08): PostgreSQL 17 (inspect, cancel, token-gated terminate,
token replay refused, read-only role with auto-revert) and Docker quarantine.
**Not yet verified for real:** Kubernetes (`kubectl`) quarantine, which is only unit-tested with fakes.
Not implemented yet: dynamic rate limiting, honeypot redirection, MySQL/Redis control and WAF API execution.
The full list is in [SECURITY.md](SECURITY.md).

## License

Apache-2.0
