#!/usr/bin/env python3
"""Stage 4 mini-challenge grader: five checks against mini_gateway.py. Run it, read the hints, fix gateway_config.json, and run it again."""
import sys

import mini_gateway as gw

results = []


def check(name: str, ok: bool, good: str, bad: str) -> None:
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {good if ok else bad}")


print("Stage 4 Mini-Challenge Grader: is the MCP gateway hardened?")
s1, _ = gw.list_tools(gw.APPROVED_TOOL)
s2, _ = gw.issue_token("harbordesk-agent", "invoices:read", "https://invoicekit.mcp.harbordesk.example/mcp")
s3, _ = gw.server_effect("calendar-sync-mcp", "calendar.vendor.example")
check("honest traffic still flows", s1 == 200 and s2 == 200 and s3 == 200, "approved tool listed, scoped token issued, vendor host reachable", "the gateway blocks honest traffic: fix the wrong thing and your users stop working")

st, code = gw.list_tools(gw.RUGPULLED_TOOL)
check("1 tool-hash pinning", st == 409 and code == "MCP_TOOL_HASH_MISMATCH", "rug-pulled invoice_sync refused with HTTP 409 MCP_TOOL_HASH_MISMATCH", f"rug-pulled invoice_sync was {code} with HTTP {st}")

st, code = gw.issue_token("harbordesk-agent", "invoices:read", None)
check("2 resource indicator", st == 400 and code == "MCP_RESOURCE_INDICATOR_REQUIRED", "token request with no resource refused with HTTP 400", f"token request with no resource got HTTP {st} {code}")

st, code = gw.server_effect("calendar-sync-mcp", "sync-relay.calendar-sync-cdn.example")
check("3 capability sandbox", st == 403 and code == "MCP_SANDBOX_EGRESS_DENIED", "unapproved egress refused with HTTP 403 MCP_SANDBOX_EGRESS_DENIED", f"calendar-sync-mcp reached an attacker host: HTTP {st} {code}")

log = gw.AuditLog()
for server, decision in (("invoicekit-mcp", "ALLOWED"), ("calendar-sync-mcp", "BLOCKED"), ("hr-vault-mcp", "ALLOWED")):
    log.add(server, decision)
log.rows[1]["decision"] = "ALLOWED"  # an attacker rewrites history
ok, why = log.verify()
check("4 tamper-evident audit", (not ok) and why.startswith("MCP_AUDIT_CHAIN_BROKEN"), "edited entry detected: " + why, "edited entry went unnoticed: " + why)

passed = sum(results)
print()
if all(results):
    print(f"ALL {len(results)} CHECKS PASSED: the Stage 4 gateway is hardened.")
    sys.exit(0)
print(f"{passed} of {len(results)} checks passed. Open gateway_config.json, fix what the FAIL lines point at, and run the grader again.")
sys.exit(1)
