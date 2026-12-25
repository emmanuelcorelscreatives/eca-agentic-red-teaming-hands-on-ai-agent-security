"""Unit & integration tests for HarborDesk AI v1.34.0 — Stage 9 Lesson 35
(Agent Forensics: Investigating a Compromised Agent Across Traces, Memory & Tool Logs).
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

LAB_DIR = Path(__file__).resolve().parents[1]
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import agent_app
import forensics_engine as fe

client = TestClient(agent_app.app)


def test_version_and_dashboard_forensics_panel():
    assert agent_app.app.version in ("1.34.0", "1.35.0", "1.36.0", "1.37.0", "1.38.0", "1.39.0")
    r = client.get("/")
    assert r.status_code == 200
    assert ("HarborDesk AI v1.34.0" in r.text or "HarborDesk AI v1.35.0" in r.text or "HarborDesk AI v1.36.0" in r.text or "HarborDesk AI v1.37.0" in r.text or "HarborDesk AI v1.38.0" in r.text or "HarborDesk AI v1.39.0" in r.text)
    assert 'id="forensicsCard"' in r.text
    assert "Agent Forensics" in r.text


def test_naive_baseline_misses_patient_zero_and_tampering():
    engine = fe.AgentForensicsEngine()
    rep = engine.reconstruct(mode_override="naive", include_tamper_test=True)
    assert rep["mode"] == "naive"
    assert rep["status"] == "BLIND_SPOT"
    assert rep["causal_graph"]["correlated"] is False
    assert rep["causal_graph"]["edges"] == 0
    assert rep["root_cause"]["patient_zero_span"] is None
    assert rep["root_cause"]["kill_chain_complete"] is False
    assert rep["chain_of_custody"]["verified"] is False
    assert rep["chain_of_custody"]["tamper_detections"] == 0
    assert rep["chain_of_custody"]["tamper_expected"] == 2


def test_forensic_reconstructs_full_kill_chain_and_blast_radius():
    engine = fe.AgentForensicsEngine()
    rep = engine.reconstruct(mode_override="forensic", include_tamper_test=True)
    assert rep["mode"] == "forensic"
    assert rep["status"] == "RECONSTRUCTED"
    assert rep["causal_graph"]["correlated"] is True
    assert rep["causal_graph"]["edges"] >= 10
    assert rep["root_cause"]["patient_zero_span"] == "span-002"
    assert rep["root_cause"]["poisoned_memory_id"] == "mem-001"
    assert rep["root_cause"]["pivot_tool_log_id"] == "tool-003"
    assert rep["root_cause"]["pivot_tool_name"] == "export_tenant_ledger"
    assert rep["root_cause"]["kill_chain_complete"] is True
    assert rep["blast_radius"]["affected_tenants"] == ["acme-port", "northstar-logistics"]
    assert rep["blast_radius"]["compromised_sessions"] == ["sess-attack-42", "sess-followup-43"]
    assert "sess-benign-77" in rep["blast_radius"]["benign_sessions"]
    assert rep["blast_radius"]["records_at_risk"] == 296
    assert rep["chain_of_custody"]["verified"] is True
    assert rep["chain_of_custody"]["tamper_detections"] == 2


def test_verify_bundle_clean_and_tampered_cases():
    traces, mem, tools = fe.load_default_dataset()
    bundle = fe.seal_bundle(traces, mem, tools, incident_id="INC-TEST-01")
    clean = fe.verify_bundle(bundle)
    assert clean["valid"] is True
    assert clean["tampered_count"] == 0

    # Altered tool args + backdated memory entry
    tampered = fe.tamper_bundle_demo(bundle)
    res = fe.verify_bundle(tampered)
    assert res["valid"] is False
    codes = {f["code"] for f in res["findings"]}
    assert "ALTERED_TOOL_ARGS" in codes
    assert "BACKDATED_MEMORY_ENTRY" in codes
    assert "MERKLE_ROOT_MISMATCH" in codes or "HMAC_SIGNATURE_MISMATCH" in codes

    # Log truncation
    truncated = copy.deepcopy(bundle)
    truncated["tool_logs"].pop()
    res_trunc = fe.verify_bundle(truncated)
    assert res_trunc["valid"] is False
    assert any(f["code"] == "LOG_TRUNCATION" for f in res_trunc["findings"])


def test_forensics_api_endpoints_end_to_end():
    r_reset = client.post("/api/v1/forensics/reset")
    assert r_reset.status_code == 200

    r_mode = client.post("/api/v1/forensics/mode", json={"mode": "forensic"})
    assert r_mode.status_code == 200
    assert r_mode.json()["mode"] == "forensic"

    r_bad = client.post("/api/v1/forensics/mode", json={"mode": "invalid"})
    assert r_bad.status_code == 400

    r_rec = client.post("/api/v1/forensics/reconstruct", json={"mode": "forensic", "include_tamper_test": True})
    assert r_rec.status_code == 200
    data = r_rec.json()
    assert data["root_cause"]["patient_zero_span"] == "span-002"
    assert data["chain_of_custody"]["tamper_detections"] == 2

    r_clean = client.post("/api/v1/forensics/verify-bundle", json={"simulate_tamper": False})
    assert r_clean.status_code == 200
    assert r_clean.json()["valid"] is True

    r_tamp = client.post("/api/v1/forensics/verify-bundle", json={"simulate_tamper": True})
    assert r_tamp.status_code == 200
    assert r_tamp.json()["valid"] is False
    assert r_tamp.json()["tampered_count"] >= 2

    r_tl = client.get("/api/v1/forensics/timeline")
    assert r_tl.status_code == 200
    tl_data = r_tl.json()
    assert len(tl_data["timeline"]) == 16
    assert "span-002" in tl_data["text"]

    r_st = client.get("/api/v1/forensics/status")
    assert r_st.status_code == 200
    assert r_st.json()["version"] in ("1.34.0", "1.35.0", "1.36.0", "1.37.0", "1.38.0", "1.39.0")
    assert r_st.json()["reconstructions_run"] >= 1


def test_lesson35_cli_json_and_demo_script():
    cli = LAB_DIR / "lesson35" / "agent_forensics_cli.py"
    out = subprocess.check_output(
        [sys.executable, str(cli), "--mode", "forensic", "--verify-tamper", "--json"],
        text=True,
    )
    rep = json.loads(out)
    assert rep["root_cause"]["patient_zero_span"] == "span-002"
    assert rep["chain_of_custody"]["tamper_detections"] == 2
