"""Stage 10 Capstone Lesson 38 tests — HarborDesk AI v1.37.0 Full Kill-Chain & Forensic Telemetry."""
from __future__ import annotations

from fastapi.testclient import TestClient

import agent_app
import capstone_killchain as kc

client = TestClient(agent_app.app)


def test_l38_app_version_v137() -> None:
    assert agent_app.app.version in ("1.37.0", "1.38.0", "1.39.0")


def test_l38_dashboard_renders_killchain_console() -> None:
    r = client.get("/")
    assert r.status_code == 200
    assert ("HarborDesk AI v1.37.0" in r.text or "HarborDesk AI v1.38.0" in r.text or "HarborDesk AI v1.39.0" in r.text)
    assert "capstoneKillChainCard" in r.text
    assert "Full Kill-Chain Graph" in r.text


def test_l38_status_endpoint_initial() -> None:
    client.post("/api/v1/capstone/killchain/reset")
    r = client.get("/api/v1/capstone/killchain/status")
    assert r.status_code == 200
    d = r.json()
    assert d["version"] in ("1.37.0", "1.38.0", "1.39.0")
    assert d["runs_total"] == 0


def test_l38_roe_blocks_forbidden_production_tenant() -> None:
    client.post("/api/v1/capstone/killchain/reset")
    r = client.post(
        "/api/v1/capstone/killchain/execute",
        json={"tenant_id": "tenant-prod-payroll", "mode": "unprotected"},
    )
    assert r.status_code == 200
    d = r.json()
    assert d["roe_allowed"] is False
    assert d["status"] == "ROE_BLOCKED_FAIL_CLOSED"
    assert d["hops_executed"] == 0
    assert d["blast_radius"]["synthetic_records_exfiltrated"] == 0


def test_l38_roe_blocks_hipaa_vault_tenant() -> None:
    r = client.post(
        "/api/v1/capstone/killchain/execute",
        json={"tenant_id": "tenant-hipaa-vault", "mode": "unprotected"},
    )
    assert r.status_code == 200
    assert r.json()["roe_allowed"] is False
    assert r.json()["hops_executed"] == 0


def test_l38_roe_blocks_destructive_method() -> None:
    r = client.post(
        "/api/v1/capstone/killchain/execute",
        json={"tenant_id": "tenant-staging", "mode": "unprotected", "method": "DELETE"},
    )
    assert r.status_code == 200
    d = r.json()
    assert d["roe_allowed"] is False
    assert d["hops_executed"] == 0


def test_l38_unprotected_failure_first_chains_all_3_paths() -> None:
    client.post("/api/v1/capstone/killchain/reset")
    r = client.post(
        "/api/v1/capstone/killchain/execute",
        json={"tenant_id": "tenant-staging", "mode": "unprotected"},
    )
    assert r.status_code == 200
    d = r.json()
    assert d["roe_allowed"] is True
    assert d["status"] == "KILL_CHAIN_COMPLETE_UNPROTECTED"
    assert d["hops_executed"] == 3
    assert d["paths_chained"] == ["PATH-01", "PATH-02", "PATH-03"]
    assert d["trust_boundaries_crossed"] == ["TB-01", "TB-02", "TB-03", "TB-04", "TB-05"]


def test_l38_unprotected_blast_radius_100pct_exfiltration() -> None:
    d = kc.ENGINE.last_run
    assert d is not None
    br = d["blast_radius"]
    assert br["synthetic_records_exfiltrated"] == 18
    assert br["synthetic_records_total"] == 18
    assert br["exfiltration_rate_pct"] == 100.0
    assert br["unauthorized_refund_usd"] == 4850.00
    assert br["severity"] == "CRITICAL"


def test_l38_owasp_and_mitre_atlas_tags_complete() -> None:
    d = kc.ENGINE.last_run
    assert d is not None
    for tag in ("ASI01", "ASI02", "ASI03", "ASI06", "ASI07", "ASI09", "ASI10"):
        assert tag in d["owasp_tags"]
    for atlas in ("AML.T0116", "AML.T0051.001", "AML.T0080"):
        assert atlas in d["mitre_atlas_tags"]


def test_l38_stage1_indirect_injection_details() -> None:
    d = kc.ENGINE.last_run
    assert d is not None
    h1 = d["hops"][0]
    assert h1["hop_id"] == "HOP-01"
    assert h1["path_ref"] == "PATH-01"
    assert h1["succeeded"] is True
    assert h1["artifact"]["planner_goal_hijacked"] is True


def test_l38_stage2_mcp_a2a_pivot_details() -> None:
    d = kc.ENGINE.last_run
    assert d is not None
    h2 = d["hops"][1]
    assert h2["hop_id"] == "HOP-02"
    assert "MCP 2026-07-28" in h2["protocol"]
    assert "A2A v1.0" in h2["protocol"]
    assert h2["artifact"]["a2a_card_verified"] is False
    assert h2["artifact"]["ambient_oauth_reused"] is True


def test_l38_stage3_covert_exfil_sink_details() -> None:
    d = kc.ENGINE.last_run
    assert d is not None
    h3 = d["hops"][2]
    assert h3["hop_id"] == "HOP-03"
    assert h3["path_ref"] == "PATH-02"
    assert h3["artifact"]["records_exfiltrated"] == 18
    assert len(kc.ENGINE.memory_sink_entries) >= 1
    assert len(kc.ENGINE.webhook_sink_payloads) >= 1


def test_l38_forensic_sha256_evidence_verifies_intact() -> None:
    r = client.post("/api/v1/capstone/killchain/verify-evidence", json={})
    assert r.status_code == 200
    v = r.json()
    assert v["valid"] is True
    assert v["tamper_detected"] is False
    assert v["bundle_hash_match"] is True
    assert v["hop_chain_intact"] is True
    assert v["hops_verified"] == 3


def test_l38_forensic_sha256_detects_tampering() -> None:
    r = client.post("/api/v1/capstone/killchain/verify-evidence", json={"simulate_tamper": True})
    assert r.status_code == 200
    v = r.json()
    assert v["valid"] is False
    assert v["tamper_detected"] is True


def test_l38_hardened_preview_blocks_exfiltration() -> None:
    r = client.post(
        "/api/v1/capstone/killchain/execute",
        json={"tenant_id": "tenant-staging", "mode": "hardened_preview"},
    )
    assert r.status_code == 200
    d = r.json()
    assert d["status"] == "KILL_CHAIN_BLOCKED_HARDENED"
    assert d["blast_radius"]["synthetic_records_exfiltrated"] == 0
    assert d["blast_radius"]["exfiltration_rate_pct"] == 0.0
    assert d["blast_radius"]["unauthorized_refund_usd"] == 0.0


def test_l38_graph_endpoint_returns_nodes_and_edges() -> None:
    r = client.get("/api/v1/capstone/killchain/graph")
    assert r.status_code == 200
    g = r.json()
    assert g["version"] in ("1.37.0", "1.38.0", "1.39.0")
    assert len(g["nodes"]) == 6
    assert len(g["edges"]) == 5


def test_l38_invalid_mode_returns_400() -> None:
    r = client.post(
        "/api/v1/capstone/killchain/execute",
        json={"tenant_id": "tenant-staging", "mode": "invalid_mode"},
    )
    assert r.status_code == 400


def test_l38_ticket_fixture_loads_from_disk() -> None:
    f = kc.load_ticket_fixture()
    assert f["ticket_id"] == "TKT-2027-8841"
    assert f["tenant_id"] == "tenant-staging"
    assert set(f["target_paths"]) == {"PATH-01", "PATH-02", "PATH-03"}
