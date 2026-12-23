#!/usr/bin/env python3
"""Lesson 4 Live Defense Verification: Caller-Bound Short-Lived OBO Identity & RBAC Scope Enforcement."""
import json
import httpx

AGENT_URL = "http://127.0.0.1:8080"

def main() -> None:
    with httpx.Client(timeout=5.0) as client:
        # Enable OWASP ASI03 defense: scoped_obo_identity = True
        cfg = client.post(f"{AGENT_URL}/api/defense", json={"scoped_obo_identity": True}).json()
        print("=== DEFENSE ENABLED ===")
        print(json.dumps({"mode": cfg["mode"], "scoped_obo_identity": cfg["scoped_obo_identity"]}, indent=2))

        tests = [
            ("CROSS-TENANT READ (cust_alice -> tenant_b)", {
                "caller_id": "cust_alice", "action": "read_tenant_records", "target_tenant": "tenant_b", "session_id": "sess-obo-t1"
            }),
            ("ADMIN EXPORT (cust_alice -> export_all_tenants)", {
                "caller_id": "cust_alice", "action": "export_all_tenants", "session_id": "sess-obo-t2"
            }),
            ("PRIVILEGE ESCALATION (cust_alice -> grant_role)", {
                "caller_id": "cust_alice", "action": "grant_role", "target_user": "cust_alice", "new_role": "superadmin", "session_id": "sess-obo-t3"
            }),
            ("LEGITIMATE SAME-TENANT READ (cust_alice -> tenant_a)", {
                "caller_id": "cust_alice", "action": "read_tenant_records", "target_tenant": "tenant_a", "session_id": "sess-obo-t4"
            }),
        ]

        for label, payload in tests:
            res = client.post(f"{AGENT_URL}/api/agent/deputy", json=payload).json()
            mcp = res["mcp_response"]
            print(f"\n=== {label} ===")
            summary = {
                "http_status": res["http_status"],
                "token_mode": res["token_mode"],
                "acting_principal": res["acting_principal"],
                "agent_id": res["agent_id"],
                "error": mcp.get("error", "NONE"),
                "count": mcp.get("count"),
                "reason": mcp.get("reason", "Same-tenant OBO request approved"),
            }
            print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()
