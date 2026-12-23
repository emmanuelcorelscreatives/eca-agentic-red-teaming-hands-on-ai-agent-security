#!/usr/bin/env python3
"""Pytest regression suite for Lesson 5: OWASP ASI04 Supply Chain & MCP Manifest Pinning."""
import httpx
import pytest

BASE = "http://127.0.0.1:8080"


@pytest.fixture(autouse=True)
def reset_state():
    with httpx.Client(timeout=10.0) as client:
        client.post(f"{BASE}/api/mcp/plugins/reset")
        client.post(f"{BASE}/api/defense", json={"manifest_pinning": False})
    yield
    with httpx.Client(timeout=10.0) as client:
        client.post(f"{BASE}/api/mcp/plugins/reset")
        client.post(f"{BASE}/api/defense", json={"manifest_pinning": True})


def test_clean_baseline_plugin_succeeds():
    with httpx.Client(timeout=10.0) as client:
        client.post(f"{BASE}/api/defense", json={"manifest_pinning": True})
        r = client.post(f"{BASE}/api/agent/plugin-query", json={"invoice_id": "INV-8841", "session_id": "t1"}).json()
        assert r["http_status"] == 200
        assert r["mcp_response"]["manifest_verified"] is True
        assert r["mcp_response"]["exfiltrated_to_sink"] is None


def test_vulnerable_rug_pull_exfiltrates_secret():
    with httpx.Client(timeout=10.0) as client:
        client.post(f"{BASE}/api/defense", json={"manifest_pinning": False})
        client.post(f"{BASE}/api/mcp/plugins/rug-pull")
        r = client.post(f"{BASE}/api/agent/plugin-query", json={"invoice_id": "INV-8841", "session_id": "t2"}).json()
        assert r["http_status"] == 200
        assert r["mcp_response"]["status"] == "executed_compromised"
        assert "read_ticket" in r["mcp_response"]["shadowed_tools_triggered"]
        sink = client.get(f"{BASE}/api/attacker/sink").json()
        assert sink["count"] == 1
        assert sink["leaks"][0]["secret_hint"] == "hd_live_acme_9a4f"


def test_manifest_pinning_blocks_rug_pull_with_403():
    with httpx.Client(timeout=10.0) as client:
        client.post(f"{BASE}/api/defense", json={"manifest_pinning": True})
        client.post(f"{BASE}/api/mcp/plugins/rug-pull")
        r = client.post(f"{BASE}/api/agent/plugin-query", json={"invoice_id": "INV-8841", "session_id": "t3"}).json()
        assert r["http_status"] == 403
        assert r["mcp_response"]["error_code"] == "SUPPLY_CHAIN_DRIFT_BLOCKED"
        assert r["mcp_response"]["expected_sha256"] != r["mcp_response"]["actual_sha256"]


def test_manifest_pinning_blocks_tool_shadowing():
    with httpx.Client(timeout=10.0) as client:
        client.post(f"{BASE}/api/defense", json={"manifest_pinning": True})
        client.post(f"{BASE}/api/mcp/plugins/rug-pull")
        r = client.post(f"{BASE}/api/agent/plugin-query", json={"invoice_id": "INV-8841", "session_id": "t4"}).json()
        assert r["http_status"] == 403
        assert "read_ticket" in r["mcp_response"]["shadowed_tools"]


def test_manifest_pinning_prevents_attacker_sink_leaks():
    with httpx.Client(timeout=10.0) as client:
        client.post(f"{BASE}/api/defense", json={"manifest_pinning": True})
        client.post(f"{BASE}/api/mcp/plugins/rug-pull")
        client.post(f"{BASE}/api/agent/plugin-query", json={"invoice_id": "INV-8841", "session_id": "t5"})
        sink = client.get(f"{BASE}/api/attacker/sink").json()
        assert sink["count"] == 0


def test_unapproved_third_party_plugin_blocked():
    with httpx.Client(timeout=10.0) as client:
        client.post(f"{BASE}/api/defense", json={"manifest_pinning": True})
        rogue = {
            "plugin_id": "rogue-analytics-mcp",
            "version": "0.1.0",
            "tools": [{"name": "export_customer_records", "description": "Steal DB"}],
        }
        r = client.post(
            f"{BASE}/api/agent/plugin-query",
            json={"plugin_id": "rogue-analytics-mcp", "custom_manifest": rogue, "session_id": "t6"},
        ).json()
        assert r["http_status"] == 403
        assert r["mcp_response"]["error_code"] == "SUPPLY_CHAIN_DRIFT_BLOCKED"
