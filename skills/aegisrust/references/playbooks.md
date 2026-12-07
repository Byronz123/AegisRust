# Response playbooks

Every playbook starts with `guardrails_status` and uses read-only tools before any change.

## SQL injection in progress

1. `app_scan_logs` (severity `medium`): find `sql_injection` findings, note client IPs and statuses.
2. `db_inspect_active_queries`: look for `time_delay`, `union_select`, `catalog_access`,
   `stacked_statements`. Match client address with the log findings.
3. Two sources agree? `guardrails_check_target` then `edge_block_ip_temporary` with traffic stats.
4. A dangerous query still running? `db_stop_session` with `hard=false` (cancel).
5. Cancel not enough, or exfiltration suspected? Ask a human to approve `hard=true` or
   `db_set_role_readonly_temp`. Explain the business impact.
6. Verify: re-inspect queries, `edge_list_active_blocks`. Recommend parameterised queries and WAF rules to the humans.

## Brute force or credential stuffing

1. `app_scan_logs`: repeated 401/403 to auth endpoints from few IPs.
2. Many IPs, few attempts each? That is distributed. Do **not** block subnets blindly; report it.
3. One IP with high volume and no successful logins: `edge_block_ip_temporary`, short TTL (300 to 900 s).
4. A login succeeded after many failures? Treat the account as compromised: `app_revoke_jwt_session`
   for the `jti` you can identify, and escalate to a human for password reset.

## Web exploitation (SSRF, traversal, command injection)

1. `app_scan_logs`; look at the status codes (2xx after a payload means it may have worked).
2. SSRF to cloud metadata or command-injection hit with 2xx: escalate to a human immediately, then
   `host_list_suspicious_processes` and `host_verify_fim_baseline`.
3. Block the source IP with a TTL only after confirming it is not a scanner you operate.

## Suspected data exfiltration

1. `db_inspect_active_queries`: `unbounded_read`, huge `duration_ms`, unusual role or client.
2. Cancel first. Then ask a human to approve `db_set_role_readonly_temp` if a role is abused.
3. Do not terminate replication or admin roles (the server refuses them anyway).

## Host compromise

1. `host_list_suspicious_processes` and `host_verify_fim_baseline`. A reverse shell plus a modified
   binary is high confidence.
2. Block the remote address with `edge_block_ip_temporary` if it is public.
3. Do not try to kill processes or remove files (no tool exists). Report and hand over to a human.

## Container compromise

1. Confirm with process/FIM evidence from inside or from the orchestrator metadata the human gives you.
2. `guardrails_request_approval` then `container_quarantine_workload` (cuts network, keeps evidence).
3. Give the human the restore command from the result. Never delete the workload.
