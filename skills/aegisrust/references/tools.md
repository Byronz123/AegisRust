# AegisRust tool reference

Risk tiers are enforced by the server. **High** means a human approval token is required
when the server runs live. In dry-run every tier is simulated.

## Guardrails (read-only)

| Tool | Purpose |
|---|---|
| `guardrails_status` | dry-run flag, rate limit, TTL range, enabled features. Call first. |
| `guardrails_check_target` | `kind` = `ip` \| `cidr` \| `identity`. Says if the target is protected. |
| `guardrails_sanitize_payload` | Neutralise injection text and wrap in an untrusted envelope. |
| `guardrails_request_approval` | Tells the human how to approve. Never returns a token. |

## Network edge

| Tool | Tier | Reversal |
|---|---|---|
| `edge_list_active_blocks` | read-only | n/a |
| `edge_block_ip_temporary` (`ip`, `ttl_secs`, `reason`, optional traffic stats) | low | kernel timeout expires the entry |
| `edge_block_subnet_temporary` (`cidr`, `ttl_secs`, `reason`, `approval_token`) | **high** | timeout; IPv4 prefix must be /16 or longer, IPv6 /48 or longer |

Always pass `requests`, `successful`, `distinct_users`, `attack_signature_hits` when you have them.
The guard refuses sources that look like shared NAT or mostly-healthy traffic.

## Application

| Tool | Tier | Notes |
|---|---|---|
| `app_scan_logs` (`file`, `max_lines`, `severity_min`) | read-only | File must be a plain name inside the configured log directory. Output is an untrusted envelope. |
| `app_revoke_jwt_session` (`jti`, `ttl_secs`, `reason`) | medium | Deny-list entry expires with the TTL. Narrowest session action. |
| `app_check_jwt_revoked` (`jti`) | read-only | Use to verify. |

## Database (PostgreSQL)

| Tool | Tier | Notes |
|---|---|---|
| `db_inspect_active_queries` | read-only | SQL text is sanitised. `assessment.flags` come from a real SQL parser. |
| `db_stop_session` (`pid`, `hard`, `reason`, `approval_token`) | medium (cancel) / **high** (`hard=true`) | The session owner is read from the database, not from you. Protected roles are refused. |
| `db_set_role_readonly_temp` (`role`, `ttl_secs`, `approval_token`) | **high** | Affects new sessions of the role. Auto-restores after the TTL. |
| `db_restore_role_writable` (`role`) | low | Immediate undo. |

Flags: `time_delay`, `union_select`, `catalog_access`, `file_or_program_access`,
`stacked_statements`, `destructive_or_privilege`, `unbounded_read`, `unbounded_write`, `unparseable`.

## Host and container

| Tool | Tier | Notes |
|---|---|---|
| `host_fim_create_baseline` (`paths`) | read-only | Run only on a known-good system. Paths must be inside configured roots. |
| `host_verify_fim_baseline` | read-only | Lists modified, missing, added files. |
| `host_list_suspicious_processes` (`limit`) | read-only | Deleted binaries, execution from temp dirs, reverse-shell command lines. |
| `container_quarantine_workload` (`runtime`, `name`, `namespace`, `approval_token`) | **high** | Cuts the network, never kills. Reversal command is in the result. |

## Escalation ladder

```
observe -> cancel query / revoke one jti / block one IP (TTL)
        -> restrict role read-only (approval) / quarantine workload (approval)
        -> block subnet / terminate session (approval)
        -> human incident response
```
Move up one step only when the previous step failed to stop the activity and you have
re-verified with a read-only tool.

## Not implemented (do not promise these)

Dynamic rate limiting, honeypot redirection, Redis/MySQL controls and WAF API execution are
roadmap items. A Cloudflare request builder exists in the library but no tool sends it.
