# Security Policy

## Scope and ethics

AegisRust is **defensive-only** software. Pull requests that add offensive capability
(exploitation, scanning of third-party systems, brute forcing, hack-back, evasion) are
rejected and may be reported.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | yes       |

## Security guarantees (and what tests prove them)

| Guarantee | Enforced by |
|---|---|
| No memory-unsafe code | `#![forbid(unsafe_code)]` in every crate, `unsafe_code = "forbid"` workspace lint, CI grep |
| Dry-run by default; going live needs 4 independent signals | `build_policy` in `mcp-server`, smoke test |
| Protected targets cannot be blocked (loopback, private, link-local, metadata, mapped IPv6, configured CIDRs, critical identities) | `core-guardrails` unit tests |
| High-risk actions need a single-use, expiring, action- and target-bound HMAC token minted out-of-band | `hitl.rs` tests: replay, expiry, wrong target, forged, wrong secret |
| Blast radius cap (circuit breaker) | engine tests, smoke test |
| Attacker text reaches the LLM only sanitised and enveloped | sanitizer tests (ANSI, bidi, zero-width, tag characters, NFKC, delimiter forgery) |
| No shell, no string-built SQL | argv vectors / JSON stdin / bound parameters; identifiers validated |
| Log and FIM reads are path-confined, symlinks are not followed | skill tests |
| HTTP transport: bearer token, loopback bind only, Host validation | manual curl checks (see `docs/ARCHITECTURE.md`) |
| Tamper-evident audit journal; refuses to start on a broken chain | journal tests: edited line, deleted line |
| Approval tokens cannot be replayed after a restart | `token_replay_is_refused_after_restart` |
| Memory cannot be poisoned into trusting an attacker | agent cannot record false positives; human token required; server refuses to act on human-cleared indicators |

## Known limits (read these)

* Prompt-injection filtering is **defence in depth, not a guarantee**. The real boundary is that
  the engine, not the model, decides what is allowed.
* Without `journal_path` the approval ledger, incident memory and audit trail are in memory and lost on
  restart. With it, consumed tokens and memory survive restarts and tampering is detected. The JWT deny
  list is still in memory only.
* A hash chain cannot detect truncation of the newest entries on its own: anchor the `head` hash
  from `audit_verify_chain` in an external system.
  The database read-only auto-revert is a task in the process; if the server dies before it
  fires, run `db_restore_role_writable` or `ALTER ROLE ... RESET default_transaction_read_only`.
* Not implemented yet: dynamic rate limiting, honeypot redirection, MySQL/Redis control,
  WAF API execution (request builder only), Kubernetes without `kubectl`.
* The PostgreSQL executor and the Docker quarantine were run against real PostgreSQL 17 and Docker in the lab.
  The Kubernetes (`kubectl`) path is only unit-tested through fakes.
* The read-only auto-revert lives in the server process: a one-shot stdio client that exits right after the call
  also ends the revert task. Keep the server long-lived (HTTP, or an agent session) or call `db_restore_role_writable`.

## Reporting a vulnerability

Do **not** open a public issue for a bypass of the guardrails, a prompt-injection escape or
command injection.

1. Use GitHub **Private Vulnerability Reporting** (Security tab of this repository).
2. Include version, a minimal reproduction and the impact.

Targets: acknowledgement in 3 days, triage in 7 days, fix or mitigation in 30 days, credit if you wish.
