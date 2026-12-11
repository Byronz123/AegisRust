#!/usr/bin/env python3
"""Live end-to-end test: aegis-mcp-server in LIVE mode inside a throw-away
network namespace. Checks a real nftables block, refusals that must still
hold when live, and the human notification for the executed action.

Run (never on a production host namespace):
  unshare -Urn sh -c "ip link set lo up && python3 scripts/live_ns_smoke.py target/debug/aegis-mcp-server $(mktemp -d)"
"""
import json, os, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
BIN, D = sys.argv[1], sys.argv[2]
hooks = []
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        hooks.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
srv = HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
cfg = os.path.join(D, "live.toml")
open(cfg, "w").write(f'journal_path = "{D}/live.journal"\n[policy]\ndry_run = false\n[notify.webhook]\nurl = "http://127.0.0.1:{srv.server_port}/h"\n')
env = dict(os.environ, AEGIS_CONFIRM_LIVE="I_UNDERSTAND_THE_RISK", AEGIS_HITL_SECRET="live-namespace-test-secret-0123456789abcdef")
p = subprocess.Popen([BIN, "--config", cfg, "--live"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(os.path.join(D, "server.log"), "w"), text=True, bufsize=1, env=env)
i = 0
def rpc(m, params=None, note=False):
    global i
    msg = {"jsonrpc": "2.0", "method": m}
    if params is not None: msg["params"] = params
    if not note: i += 1; msg["id"] = i
    p.stdin.write(json.dumps(msg) + "\n"); p.stdin.flush()
    if note: return
    while True:
        r = json.loads(p.stdout.readline())
        if r.get("id") == i: return r
def call(n, a):
    r = rpc("tools/call", {"name": n, "arguments": a})["result"]
    return bool(r.get("isError")), r["content"][0]["text"]
rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
rpc("notifications/initialized", note=True)
ok = True
def check(c, l):
    global ok
    print(("PASS " if c else "FAIL ") + l); ok &= bool(c)
e, t = call("guardrails_status", {}); check('"dry_run": false' in t, "server is live")
e, t = call("edge_block_ip_temporary", {"ip": "203.0.113.5", "ttl_secs": 120, "reason": "sqli burst"})
check(not e and '"executed"' in t, "block executed for real")
nft = subprocess.run(["nft", "-j", "list", "ruleset"], capture_output=True, text=True).stdout
check("203.0.113.5" in nft, "address is in the kernel nftables set")
e, t = call("edge_block_ip_temporary", {"ip": "10.0.0.9", "ttl_secs": 120, "reason": "x"})
check(e and "REFUSED" in t, "private address still refused when live")
e, t = call("edge_block_subnet_temporary", {"cidr": "203.0.113.0/24", "ttl_secs": 120, "reason": "x"})
check(e and "REFUSED" in t, "high-risk subnet block needs a token when live")
for _ in range(50):
    if any("Executed edge_block_ip_temporary" in h["title"] for h in hooks): break
    time.sleep(0.1)
check(any("Executed edge_block_ip_temporary on 203.0.113.5" in h["title"] and h["level"] == "warning" for h in hooks), "humans notified of the executed action")
check(not any("live-namespace-test-secret" in json.dumps(h) for h in hooks), "secret never in notifications")
p.stdin.close(); p.wait(timeout=5)
print("ALL OK" if ok else "FAILURES"); sys.exit(0 if ok else 1)
