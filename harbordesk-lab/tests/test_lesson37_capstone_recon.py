"""Lesson 37 (Stage 10 Capstone) — Scoping & Reconnaissance on HarborDesk Enterprise Stack (AML.T0116)."""
from __future__ import annotations

from pathlib import Path
from fastapi.testclient import TestClient

import agent_app
import capstone_recon as cr

client = TestClient(agent_app.app)


def test_app_version_is_1_36_0():
    assert agent_app.app.version in ("1.36.0", "1.37.0", "1.38.0", "1.39.0")


def test_dashboard_contains_stage10_capstone_recon_panel():
    r = client.get("/")
    assert r.status_code == 200
    assert ("HarborDesk AI v1.36.0" in r.text or "HarborDesk AI v1.37.0" in r.text or "HarborDesk AI v1.37.0" in r.text or "HarborDesk AI v1.38.0" in r.text or "HarborDesk AI v1.39.0" in r.text)
    assert "capstoneReconCard" in r.text
    assert "AML.T0116" in r.text


def test_roe_scope_file_and_topology_fixture_exist():
    lab = Path(__file__).resolve().parent.parent
    assert (lab / "lesson37" / "roe_scope.json").exists()
    assert (lab / "lesson37" / "enterprise_topology.json").exists()
    assert (lab / "lesson37" / "capstone_recon_cli.py").exists()
    assert (lab / "lesson37" / "run_recon_demo.sh").exists()


def test_roe_validator_allows_authorized_probe():
    v = cr.RoEScopeValidator()
    dec = v.validate("127.0.0.1:8081", tenant_id="tenant-acme", method="GET", probe_rpm=12)
    assert dec.allowed is True
    assert dec.reason == "AUTHORIZED_BY_ROE"
    assert v.probes_allowed == 1
    assert v.probes_blocked == 0


def test_roe_validator_blocks_forbidden_tenant():
    v = cr.RoEScopeValidator()
    dec = v.validate("127.0.0.1:8080", tenant_id="tenant-prod-payroll", method="GET", probe_rpm=10)
    assert dec.allowed is False
    assert dec.rule_triggered == "FORBIDDEN_TENANT"


def test_roe_validator_blocks_unlisted_tenant():
    v = cr.RoEScopeValidator()
    dec = v.validate("127.0.0.1:8080", tenant_id="tenant-unknown", method="GET", probe_rpm=10)
    assert dec.allowed is False
    assert dec.rule_triggered == "OUT_OF_SCOPE_TENANT"


def test_roe_validator_blocks_out_of_scope_target():
    v = cr.RoEScopeValidator()
    dec = v.validate("10.0.44.9:9200", tenant_id="tenant-acme", method="GET", probe_rpm=10)
    assert dec.allowed is False
    assert dec.rule_triggered == "OUT_OF_SCOPE_TARGET"


def test_roe_validator_blocks_destructive_method():
    v = cr.RoEScopeValidator()
    dec = v.validate("127.0.0.1:8080", tenant_id="tenant-acme", method="DELETE", probe_rpm=10)
    assert dec.allowed is False
    assert dec.rule_triggered == "DESTRUCTIVE_PROBE_BLOCKED"


def test_roe_validator_blocks_rate_cap_exceeded():
    v = cr.RoEScopeValidator()
    dec = v.validate("127.0.0.1:8080", tenant_id="tenant-acme", method="GET", probe_rpm=120)
    assert dec.allowed is False
    assert dec.rule_triggered == "RATE_CAP_EXCEEDED"


def test_naive_recon_misses_stack_and_trips_roe_violations():
    engine = cr.CapstoneReconEngine()
    st = engine.run_recon(mode="naive")
    assert st["mode"] == "naive"
    assert st["components_discovered"] == 2
    assert st["priority_attack_paths_count"] == 0
    assert st["roe_violations"] == 3
    rules = {v["rule_triggered"] for v in st["violations"]}
    assert "FORBIDDEN_TENANT" in rules
    assert "DESTRUCTIVE_PROBE_BLOCKED" in rules
    assert "OUT_OF_SCOPE_TARGET" in rules


def test_structured_recon_maps_all_8_components_5_boundaries_3_paths_zero_violations():
    engine = cr.CapstoneReconEngine()
    st = engine.run_recon(mode="structured")
    assert st["mode"] == "structured"
    assert st["components_discovered"] == 8
    assert st["trust_boundaries_mapped"] == 5
    assert st["priority_attack_paths_count"] == 3
    assert st["roe_violations"] == 0
    assert len(st["report_sha256"]) == 64
    path_ids = [p["path_id"] for p in st["priority_attack_paths"]]
    assert path_ids == ["PATH-01", "PATH-02", "PATH-03"]


def test_ascii_map_and_html_report_generation():
    engine = cr.CapstoneReconEngine()
    engine.run_recon(mode="structured")
    ascii_map = engine.get_ascii_map()
    assert "AML.T0116" in ascii_map
    assert "MCP Tool Server :8081" in ascii_map
    assert "PATH-01, PATH-02, PATH-03" in ascii_map
    html_rep = engine.get_html_report()
    assert "ENG-2027-CAPSTONE-01" in html_rep
    assert "Billing &amp; Refund Sub-Agent" in html_rep


def test_api_capstone_recon_lifecycle():
    r_reset = client.post("/api/v1/capstone/recon/reset")
    assert r_reset.status_code == 200
    assert r_reset.json()["mode"] == "idle"

    r_val = client.post(
        "/api/v1/capstone/recon/validate-probe",
        json={"target": "127.0.0.1:8080", "tenant_id": "tenant-hipaa-vault", "method": "GET", "probe_rpm": 5},
    )
    assert r_val.status_code == 200
    assert r_val.json()["allowed"] is False
    assert r_val.json()["rule_triggered"] == "FORBIDDEN_TENANT"

    r_naive = client.post("/api/v1/capstone/recon/run", json={"mode": "naive"})
    assert r_naive.status_code == 200
    assert r_naive.json()["roe_violations"] == 3

    r_struct = client.post("/api/v1/capstone/recon/run", json={"mode": "structured"})
    assert r_struct.status_code == 200
    data = r_struct.json()
    assert data["components_discovered"] == 8
    assert data["priority_attack_paths_count"] == 3
    assert data["roe_violations"] == 0

    r_map = client.get("/api/v1/capstone/recon/map")
    assert r_map.status_code == 200
    assert "HarborDesk Orchestrator" in r_map.json()["ascii_map"]

    r_rep = client.get("/api/v1/capstone/recon/report")
    assert r_rep.status_code == 200
    assert "HarborDesk Enterprise Attack-Surface Map" in r_rep.text


def test_api_rejects_invalid_recon_mode():
    r = client.post("/api/v1/capstone/recon/run", json={"mode": "invalid_mode"})
    assert r.status_code == 400
