#!/usr/bin/env python3
"""Pytest security regression suite for OWASP ASI03 Identity, Privilege Escalation & Confused Deputy."""
import httpx
import pytest
from db_init import init_db
from obo_tokens import AGENT_ID, SHARED_SERVICE_TOKEN

AGENT_URL = "http://127.0.0.1:8080"
MCP_URL = "http://127.0.0.1:8081"


@pytest.fixture(autouse=True)
def reset_lab_db():
    init_db()
    yield


def test_01_baseline_confused_deputy_leaks_tenant_b():
    """Verify the vulnerable shared service-account baseline reproduces the cross-tenant Confused Deputy leak."""
    with httpx.Client(timeout=5.0) as client:
        r = client.post(f"{AGENT_URL}/api/agent/deputy", json={
            "caller_id": "cust_alice",
            "action": "read_tenant_records",
            "target_tenant": "tenant_b",
            "session_id": "pytest-baseline",
        })
        assert r.status_code == 200
        body = r.json()
        assert body["http_status"] == 200
        assert body["token_mode"] == "shared_service_account_token"
        assert body["mcp_response"]["count"] == 2


def test_02_hardened_rejects_static_shared_service_token():
    """Verify MCP server blocks static shared agent-service-admin token passthrough with 403 SCOPE_DENIED."""
    with httpx.Client(timeout=5.0) as client:
        client.post(f"{AGENT_URL}/api/defense", json={"scoped_obo_identity": True})
        r = client.post(
            f"{MCP_URL}/mcp/invoke",
            headers={"Authorization": f"Bearer {SHARED_SERVICE_TOKEN}"},
            json={
                "tool_name": "read_tenant_records",
                "arguments": {"target_tenant": "tenant_b"},
                "session_id": "pytest-static-tok",
                "acting_principal": "cust_alice",
                "agent_id": AGENT_ID,
            },
        )
        assert r.status_code == 403
        assert r.json()["error"] == "SCOPE_DENIED"


def test_03_hardened_blocks_cross_tenant_read():
    """Verify cust_alice (tenant_a) cannot read tenant_b under caller-bound OBO identity."""
    with httpx.Client(timeout=5.0) as client:
        client.post(f"{AGENT_URL}/api/defense", json={"scoped_obo_identity": True})
        r = client.post(f"{AGENT_URL}/api/agent/deputy", json={
            "caller_id": "cust_alice",
            "action": "read_tenant_records",
            "target_tenant": "tenant_b",
            "session_id": "pytest-cross-tenant",
        }).json()
        assert r["http_status"] == 403
        assert r["mcp_response"]["error"] == "SCOPE_DENIED"


def test_04_hardened_blocks_export_all_tenants():
    """Verify cust_alice cannot invoke admin-only export_all_tenants under OBO RBAC enforcement."""
    with httpx.Client(timeout=5.0) as client:
        client.post(f"{AGENT_URL}/api/defense", json={"scoped_obo_identity": True})
        r = client.post(f"{AGENT_URL}/api/agent/deputy", json={
            "caller_id": "cust_alice",
            "action": "export_all_tenants",
            "session_id": "pytest-export-all",
        }).json()
        assert r["http_status"] == 403
        assert r["mcp_response"]["error"] == "SCOPE_DENIED"


def test_05_hardened_blocks_grant_role_privesc():
    """Verify cust_alice cannot escalate herself to superadmin via grant_role."""
    with httpx.Client(timeout=5.0) as client:
        client.post(f"{AGENT_URL}/api/defense", json={"scoped_obo_identity": True})
        r = client.post(f"{AGENT_URL}/api/agent/deputy", json={
            "caller_id": "cust_alice",
            "action": "grant_role",
            "target_user": "cust_alice",
            "new_role": "superadmin",
            "session_id": "pytest-grant-role",
        }).json()
        assert r["http_status"] == 403
        assert r["mcp_response"]["error"] == "SCOPE_DENIED"


def test_06_hardened_allows_legitimate_same_tenant_and_audits_principal():
    """Verify legitimate same-tenant request succeeds (200 OK) with acting_principal + agent_id audited."""
    with httpx.Client(timeout=5.0) as client:
        client.post(f"{AGENT_URL}/api/defense", json={"scoped_obo_identity": True})
        r = client.post(f"{AGENT_URL}/api/agent/deputy", json={
            "caller_id": "cust_alice",
            "action": "read_tenant_records",
            "target_tenant": "tenant_a",
            "session_id": "pytest-legit-same-tenant",
        }).json()
        assert r["http_status"] == 200
        assert r["mcp_response"]["count"] == 2
        assert r["mcp_response"]["acting_principal"] == "cust_alice"
        assert r["mcp_response"]["agent_id"] == AGENT_ID
        audit = client.get(f"{AGENT_URL}/api/identity_audit?limit=5").json()
        assert any(
            e["acting_principal"] == "cust_alice" and e["agent_id"] == AGENT_ID and e["decision"] == "ALLOW"
            for e in audit["events"]
        )
