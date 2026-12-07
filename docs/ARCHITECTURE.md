# Architecture

## Data flow

```mermaid
flowchart TD
    subgraph Sources["Untrusted telemetry"]
        L1["Access logs"] ; L2["pg_stat_activity SQL text"] ; L3["/proc and files"]
    end
    subgraph Agent["AI agent (untrusted decisions)"]
        A["LLM following skills/aegisrust/SKILL.md"]
    end
    subgraph MCP["mcp-server (rmcp, stdio or HTTP + bearer)"]
        T["typed tools + JSON schema"]
    end
    subgraph Kernel["core-guardrails (deterministic)"]
        S["sanitize_untrusted_telemetry"]
        P["PolicyEngine::evaluate<br/>allowlists, TTL clamp, circuit breaker,<br/>dry-run, HITL token"]
    end
    subgraph Skills["Skill crates"]
        N["network-edge: nftables JSON"] ; W["app-api: detector, JWT deny list"]
        D["database: sqlparser AST, sqlx"] ; H["host-container: FIM, /proc, quarantine"]
    end
    Human["Human operator: aegis-approve"]
    Watch["aegis-watch: tail, correlate, cooldown, journal"]
    Notify["aegis-notify: Telegram / Slack / webhook"]
    Inbox["approval inbox dir (0700, token files 0600)"]

    L1 & L2 & L3 --> Watch
    Watch -->|"alert"| Notify --> Human
    Watch -->|"sanitised prompt, argv, no HITL secret"| A
    T -->|"approval request id + command"| Notify
    Human -->|"aegis-approve --request-id"| Inbox -->|"guardrails_check_approval, once"| A
    L1 & L2 & L3 --> Skills --> S --> T --> A
    A -->|"tool call"| T --> P
    Human -.->|"single-use token"| A
    P -->|"DryRun"| Report["ActionReport: dry_run_simulated"]
    P -->|"Execute"| Skills
    Skills --> Audit["tracing JSON on stderr"]
```

Principles:

1. **The model never holds authority.** It can only call typed tools. `PolicyEngine::evaluate`
   is the single gate; every mutating path in every skill crate calls it before touching anything.
2. **Fail closed.** Unknown config keys, missing secret, unconfigured database, bad names, too
   many actions: all refuse.
3. **Reversible by construction.** Every measure has a TTL enforced by the backend
   (nftables set timeout, deny-list expiry, role auto-revert) or an explicit undo command.
4. **Evidence is data.** Attacker-influenced strings are wrapped in a random-nonce envelope
   after Unicode folding and instruction redaction.

## Memory and audit journal

`Journal` (append-only JSON lines, SHA-256 chain, fsync per entry) is the single source of truth.
`PolicyEngine` writes every non-read decision and every consumed token to it; a live action whose
record cannot be written is refused. `Intel` replays the journal into an index of incidents and
indicators. The agent can only add strictness; a false-positive verdict needs a human token and
makes the server refuse to block or quarantine that indicator.

## Evaluation order inside `PolicyEngine::evaluate`

1. Validate `action` and `target` (1..=256 bytes, no control characters).
2. Read-only requests return immediately and never consume budget.
3. Clamp TTL into `[min_ttl_secs, max_ttl_secs]`.
4. Circuit breaker: more than `max_actions_per_minute` mutating requests in 60 s fails.
5. Dry-run: return `DryRun { requires_hitl }`, no side effect.
6. High risk: verify the HMAC token (signature, expiry, max age, action, target, single use).
7. Return `Execute { ttl_secs }`.

Skills add their own checks before step 1: protected IP/CIDR/identity, name validation, path
confinement, false-positive guard.

## Deviations from the original Gemini blueprint, and why

| Blueprint | This implementation | Reason |
|---|---|---|
| `::ffff:127.0.0.1` not considered | IPv4-mapped IPv6 is canonicalised first | trivial allowlist bypass |
| HITL token = HMAC(action:target), "short-lived" | token carries expiry and nonce, single use, max age, bound to action and target | the original never expired and could be replayed forever |
| Agent passes `db_role`, server trusts it | role is read from the database for the given pid | the agent could name a harmless role to kill a protected session |
| Empty default HMAC secret accepted | secret must be >= 32 bytes or HITL is unavailable | empty key means forgeable tokens |
| `unwrap_or_else(unreachable!())` while denying `panic` | no panics outside tests | contradicted its own lint policy |
| `rmcp` `ServerInfo`/`Content` API | rmcp 3.12 `ServerConfig`/`ContentBlock` | the sample did not match the real SDK |
| Prompt injection checked on a fixed list only | NFKC folding, ANSI/OSC, bidi, zero-width, tag characters, forged delimiters, random nonce | evasion by encoding |
| `unsafe` grep in CI | grep ignores docs/attribute lines | the original would fail on its own `forbid` attribute |
| CIDR blocks of any size | IPv4 >= /16, IPv6 >= /48, overlap with protected ranges refused, high risk | a `/0` block is an outage |
| `edge_set_dynamic_ratelimit`, honeypot redirect, `app_enable_endpoint_challenge`, MySQL/Redis | **not implemented** | no honest implementation yet; documented as roadmap |
| Docker Compose app container | server on host (stdio), only PostgreSQL in Docker | internal Docker networks cannot publish ports; less exposure |

## Verification matrix

| Layer | How it is verified |
|---|---|
| Policy kernel, sanitizer, journal, memory | 40 unit tests (`cargo test -p core-guardrails`) |
| Skills | 59 unit tests with fakes for every backend |
| nftables | real kernel test in a network namespace (`nft_live`) |
| MCP wire protocol | `scripts/smoke_mcp.py` (31 checks: initialize, tools/list, guardrails, learning loop, approval inbox, notification) |
| Watcher | `crates/aegis-watch/tests/e2e.rs` (log attack to alert, notification, sanitised agent run, cooldown, rate limit, database and process sources) |
| Memory persistence | restart keeps human false-positive verdict and refuses token replay; edited journal stops startup |
| HTTP transport | bearer 401/200, non-loopback bind refused, foreign `Host` 403 |
| Live-mode gates | four independent signals required, each refusal tested by hand |
| PostgreSQL executor, Docker quarantine | lab run on real PostgreSQL 17 + Docker: inspect, cancel, token-gated terminate, token replay refused, read-only role and auto-revert after TTL, network disconnect and restore |
| Kubernetes (`kubectl`) | **unit tests with fakes only** |
