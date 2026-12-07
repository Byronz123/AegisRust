# AegisRust tool reference

Risk tiers are enforced by the server. **High** means a human approval token is required
when the server runs live. In dry-run every tier is simulated.

## Guardrails (read-only)

| Tool | Purpose |
|---|---|
| `guardrails_status` | dry-run flag, rate limit, TTL range, enabled features. Call first. |
| `guardrails_check_target` | `kind` = `ip` \| `cidr` \| `identity`. Says if the target is protected. |
| `guardrails_sanitize_payload` | Neutralise injection text and wrap in an untrusted envelope. |
| `guardrails_request_approval` | `action`, `target`, `justification`. Notifies humans, returns a `request_id`. Only for `edge_block_subnet_temporary`, `db_terminate_session`, `db_set_role_readonly_temp`, `container_quarantine_workload`. Never returns a token. |
| `guardrails_check_approval` | `request_id`. Returns `pending`, `expired`, or `approved` with a single-use token for exactly that action and target. |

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

## Memory and audit

| Tool | Who | Notes |
|---|---|---|
| `intel_lookup` (`kind`, `value`) | agent, read-only | History, `requires_human`, `suggested_ttl_secs` (base x 2^confirmed, capped). |
| `intel_recent_lessons` (`limit`) | agent, read-only | Read at session start. |
| `incident_open` (`title`, `severity`, `indicators`) | agent | Returns `incident_id`. |
| `incident_add_evidence` (`incident_id`, `source_tool`, `summary`) | agent | Factual summary of a tool result. |
| `incident_close` (`incident_id`, `outcome`, `lessons`) | agent | `confirmed` needs 2+ evidence; `false_positive` is refused. |
| `incident_list` (`only_open`, `limit`) | agent, read-only | |
| `intel_record_false_positive` (`kind`, `value`, `note`, `approval_token`) | **human only** | Token target is the normalised key, e.g. `ip:203.0.113.5`. |
| `audit_verify_chain` | agent, read-only | Verifies the hash chain of the journal file. |

Indicator kinds: `ip`, `cidr`, `identity`, `jti`, `workload` (`docker:<name>` or
`k8s:<namespace>/<pod>`), `hash` (SHA-256 hex). Values are normalised, so `::ffff:1.2.3.4`
and `1.2.3.4` are the same indicator.

Blocks on an IP and quarantines of a workload that a human marked as false positive are refused
by the server.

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
