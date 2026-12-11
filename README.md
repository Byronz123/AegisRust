# AegisRust

A **defensive-only Blue Team toolkit for AI agents**, written in Rust and exposed over the
**Model Context Protocol (MCP)**. No outbound scanning, no exploitation, no hack-back.

The model never holds authority: a deterministic policy engine decides what is allowed,
everything starts in dry-run, and high-risk actions need a token issued by a human.

## What is inside

| Crate | Purpose |
|---|---|
| `core-guardrails` | Policy engine (dry-run default, protected targets, TTL clamp, circuit breaker), single-use HMAC human approval tokens, prompt-injection sanitizer, hash-chained audit journal, incident memory |
| `skill-network-edge` | Temporary IP/subnet blocks via nftables (JSON interface, kernel-enforced timeout), false-positive guard for shared NAT, Cloudflare request builder |
| `skill-app-api` | Detects SQLi, XSS, SSRF, path traversal and command injection in HTTP logs (composite scoring, linear-time regexes), JWT revocation |
| `skill-database` | AST-based SQL risk analysis (`sqlparser`), cancel/terminate sessions, temporary read-only roles (PostgreSQL) |
| `skill-host-container` | File integrity monitoring (BLAKE3), suspicious process detection from `/proc`, Docker/Pod quarantine that keeps the workload alive for forensics |
| `mcp-server` | `aegis-mcp-server` (27 tools; stdio and HTTP with bearer token) and `aegis-approve` (human approval CLI, optional approval inbox) |
| `aegis-watch` | Always-on watcher daemon: tails access logs (rotation-aware), watches PostgreSQL sessions and processes, correlates findings, journals alerts, notifies humans and triggers the agent |
| `aegis-notify` | Human notifications to Telegram, Slack and generic webhooks; secrets only from environment, never logged |
| `skills/aegisrust` | **Skill for AI agents**: operating procedure, hard rules, tool reference, incident playbooks, learning loop, evals |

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

## Always on: watcher, notifications and approvals from your phone

The MCP server only acts when an agent calls it. `aegis-watch` closes the loop:

```text
access logs / pg_stat_activity / /proc
        -> aegis-watch (detect, correlate per IP, cooldown, journal)
        -> Telegram / Slack / webhook alert for humans
        -> agent CLI started with a sanitised prompt (rate-limited, timeout, no HITL secret)
        -> agent uses aegis-mcp-server tools under the policy engine
        -> high-risk step: guardrails_request_approval -> humans get the exact aegis-approve command
        -> human runs it -> token lands in the approval inbox -> agent collects it once
```

```bash
cargo build --release -p aegis-watch -p mcp-server
cp config/watch.example.toml /etc/aegis/watch.toml        # edit paths, agent command, sinks
aegis-watch --config /etc/aegis/watch.toml --check        # validates config and sinks
aegis-watch --config /etc/aegis/watch.toml                # or use deploy/systemd/
```

* The watcher never mitigates anything itself; every action still goes through the policy engine.
* The agent runs from an argv vector (no shell), with a timeout, a per-hour budget, and with
  `AEGIS_HITL_SECRET`, `AEGIS_CONFIRM_LIVE`, `DATABASE_URL` and the notification secrets removed from
  its environment, so it cannot approve its own actions.
* When the budget is spent or the queue is full, humans are told which alerts nobody handled.
* Notification secrets come only from environment variables (`AEGIS_TELEGRAM_BOT_TOKEN`,
  `AEGIS_SLACK_WEBHOOK_URL`, ...). Only `https` endpoints are accepted (plain `http` only on loopback).
  Messages carry the approve command and request id, never a token.

Run the MCP server for the agent as its own service (HTTP transport, `deploy/systemd/`), so the
server process holds the HITL secret and the agent process does not.

## Safe by default

* Starts in **dry-run**. Going live needs four independent signals: `dry_run = false` in the config,
  the `--live` flag, `AEGIS_CONFIRM_LIVE=I_UNDERSTAND_THE_RISK`, and `AEGIS_HITL_SECRET` (at least 32 bytes).
* High-risk actions need a human-issued token that is bound to one action and one target, expires, and works once:

  ```bash
  AEGIS_HITL_SECRET=... aegis-approve --action db_terminate_session --target pid:4242 --ttl 300
  # or, answering a notification, straight into the approval inbox:
  AEGIS_HITL_SECRET=... aegis-approve --action db_terminate_session --target pid:4242 \
      --request-id <id from the message> --inbox /var/lib/aegis/inbox
  ```
* Protected targets cannot be touched by the AI: loopback, private ranges, link-local, cloud metadata,
  IPv4-mapped IPv6, critical roles and your own CIDRs.
* All attacker-influenced text passes through the sanitizer and is wrapped in a random-nonce envelope.
* HTTP transport binds to loopback only, requires `AEGIS_HTTP_TOKEN` and validates the `Host` header.
  Put a TLS reverse proxy in front of it.

## The agent gets better with every incident

The model is not retrained; the system remembers. Every decision, incident, piece of evidence,
outcome and lesson goes into a tamper-evident, hash-chained journal that is replayed on start.

* `intel_lookup` recalls an indicator's history and suggests a longer TTL for repeat offenders.
* `intel_recent_lessons` hands the next session what earlier sessions learned.
* The memory is asymmetric to resist poisoning: the agent can only make it stricter. Clearing an
  indicator as a false positive needs a human token, and the server then refuses to act on it.
* Consumed approval tokens survive restarts; a tampered journal stops the server from starting.

See [skills/aegisrust/references/learning.md](skills/aegisrust/references/learning.md).

No defence makes a system impossible to break into. AegisRust aims for a small blast radius,
fast and reversible response, and an audit trail humans can trust.

More: [SECURITY.md](SECURITY.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [lab/README.md](lab/README.md).

## Honest status

Verified: unit and integration tests across the workspace, a real nftables test inside a network namespace,
the server running **live** inside a throw-away network namespace (`scripts/live_ns_smoke.py`: real kernel
block, refusals still enforced, notification of the executed action),
an MCP stdio smoke test (31 checks, including the approval inbox round trip and the webhook notification),
watcher end-to-end tests (real files, a real child process as the agent, a real HTTP receiver),
HTTP auth checks, `clippy -D warnings` and `cargo audit`.
**Telegram and Slack delivery is tested against local mock servers only**: the request format follows
their public APIs, but it has not been run against the real services with real credentials.
Verified against real services in the lab (2026-12-08): PostgreSQL 17 (inspect, cancel, token-gated terminate,
token replay refused, read-only role with auto-revert) and Docker quarantine.
**Not yet verified for real:** Kubernetes (`kubectl`) quarantine, which is only unit-tested with fakes.
Not implemented yet: dynamic rate limiting, honeypot redirection, MySQL/Redis control and WAF API execution.
The full list is in [SECURITY.md](SECURITY.md).

## Keeping disk usage down

Rust build output grows quickly. The workspace profiles keep debug info small (none for dependencies),
and `scripts/cargo_gc.sh` trims the target directory: it drops incremental caches, artifacts not rebuilt
for 7 days, and the whole directory above 3 GB (`AEGIS_TARGET_MAX_MB`, `AEGIS_TARGET_MAX_AGE_DAYS`).
It only touches directories that carry Cargo's `CACHEDIR.TAG`.

* `scripts/check.sh` runs every check and trims afterwards, even when a check fails.
* `git config core.hooksPath .githooks` trims in the background after each pull or branch switch.

## License

Apache-2.0
