#!/usr/bin/env python3
"""Call tools on aegis-mcp-server over stdio, for labs and manual checks.

  scripts/mcp_call.py --bin target/debug/aegis-mcp-server \
      guardrails_status '{}' \
      db_inspect_active_queries '{"min_duration_ms": 0}'

Environment (DATABASE_URL, AEGIS_*) is passed through to the server.
"""
import argparse
import json
import subprocess
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--bin", default="target/debug/aegis-mcp-server")
ap.add_argument("--config")
ap.add_argument("calls", nargs="+", help="alternating: tool_name '{json args}'")
a = ap.parse_args()
if len(a.calls) % 2:
    sys.exit("calls must be pairs: tool_name json_args")

cmd = [a.bin] + (["--config", a.config] if a.config else [])
p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
n = 0


def rpc(method, params=None, notify=False):
    global n
    m = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        m["params"] = params
    if not notify:
        n += 1
        m["id"] = n
    p.stdin.write(json.dumps(m) + "\n")
    p.stdin.flush()
    while not notify:
        line = p.stdout.readline()
        if not line:
            sys.exit("server closed")
        r = json.loads(line)
        if r.get("id") == n:
            return r


rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "mcp_call", "version": "1"}})
rpc("notifications/initialized", notify=True)
rc = 0
for tool, args in zip(a.calls[::2], a.calls[1::2]):
    r = rpc("tools/call", {"name": tool, "arguments": json.loads(args)})
    res = r.get("result", {})
    flag = "ERROR/REFUSED" if res.get("isError") else "ok"
    print(f"=== {tool} [{flag}]")
    print(res["content"][0]["text"] if res.get("content") else json.dumps(r))
    rc |= bool(res.get("isError"))
p.stdin.close()
p.wait(timeout=5)
sys.exit(rc)
