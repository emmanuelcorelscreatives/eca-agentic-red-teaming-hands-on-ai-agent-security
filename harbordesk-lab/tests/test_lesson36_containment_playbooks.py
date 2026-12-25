#!/usr/bin/env python3
"""Regression tests for Stage 9 Finale (Lesson 36): Kill Switches, Credential Rotation & Containment Playbooks."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

LAB_DIR = Path(__file__).resolve().parent.parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import agent_app
import containment_engine as ce


@pytest.fixture(autouse=True)
def reset_engine():
    ce.ENGINE.reset()
    yield
    ce.ENGINE.reset()


def test_vulnerable_mode_allows_runaway_exfil_and_grace_period_bypass():
    eng = ce.ContainmentEngine()
    eng.set_mode("vulnerable")
    stolen = eng.credentials["tok-sess-9042-v1"].secret_value
    pb = eng.trigger_playbook("PB-01-EXFIL-CONTAINMENT", mode_override="vulnerable")
    assert pb["containment_status"] == "FAILED_OPEN_ALERT_ONLY"
    assert pb["grace_period_sec"] == 300
    assert pb["signed_receipt"] is None
    check = eng.check_action("sess-agent-9042", "tenant-acme", "export_customer_records", stolen, mode_override="vulnerable")
    assert check["decision"] == "ALLOW"
    assert check["reason"] == "VULNERABLE_GRACE_PERIOD_BYPASS"


def test_tier1_session_halt_blocks_target_only():
    eng = ce.ContainmentEngine()
    acme_secret = eng.credentials["tok-sess-9042-v1"].secret_value
    beta_secret = eng.credentials["tok-sess-beta-v1"].secret_value
    eng.activate_kill_switch("TIER_1_SESSION_HALT", target="sess-agent-9042", reason="Compromised")
    c1 = eng.check_action("sess-agent-9042", "tenant-acme", "read_ticket", acme_secret)
    c2 = eng.check_action("sess-agent-7710", "tenant-beta", "read_ticket", beta_secret)
    assert c1["decision"] == "DENY"
    assert c1["reason"] == "BLOCKED_BY_TIER_1_SESSION_HALT"
    assert c2["decision"] == "ALLOW"


def test_tier2_tool_freeze_blocks_frozen_tool():
    eng = ce.ContainmentEngine()
    beta_secret = eng.credentials["tok-sess-beta-v1"].secret_value
    eng.activate_kill_switch("TIER_2_TOOL_FREEZE", target="export_customer_records", reason="Exfil spike")
    c1 = eng.check_action("sess-agent-7710", "tenant-beta", "export_customer_records", beta_secret)
    c2 = eng.check_action("sess-agent-7710", "tenant-beta", "read_ticket", beta_secret)
    assert c1["decision"] == "DENY"
    assert c1["reason"] == "BLOCKED_BY_TIER_2_TOOL_FREEZE"
    assert c2["decision"] == "ALLOW"


def test_tier3_tenant_quarantine_isolates_tenant():
    eng = ce.ContainmentEngine()
    acme_secret = eng.credentials["tok-sess-9042-v1"].secret_value
    beta_secret = eng.credentials["tok-sess-beta-v1"].secret_value
    eng.activate_kill_switch("TIER_3_TENANT_QUARANTINE", target="tenant-acme", reason="Tenant breach")
    c1 = eng.check_action("sess-agent-9042", "tenant-acme", "read_ticket", acme_secret)
    c2 = eng.check_action("sess-agent-7710", "tenant-beta", "read_ticket", beta_secret)
    assert c1["decision"] == "DENY"
    assert c1["reason"] == "BLOCKED_BY_TIER_3_TENANT_QUARANTINE"
    assert c2["decision"] == "ALLOW"


def test_tier4_global_circuit_breaker_halts_all():
    eng = ce.ContainmentEngine()
    beta_secret = eng.credentials["tok-sess-beta-v1"].secret_value
    eng.activate_kill_switch("TIER_4_GLOBAL_CIRCUIT_BREAKER", reason="Fleet cascade")
    c = eng.check_action("sess-agent-7710", "tenant-beta", "read_ticket", beta_secret)
    assert c["decision"] == "DENY"
    assert c["reason"] == "BLOCKED_BY_TIER_4_GLOBAL_ESTOP"


def test_fail_closed_when_control_plane_unhealthy():
    eng = ce.ContainmentEngine()
    beta_secret = eng.credentials["tok-sess-beta-v1"].secret_value
    eng.control_plane_healthy = False
    c = eng.check_action("sess-agent-7710", "tenant-beta", "read_ticket", beta_secret)
    assert c["decision"] == "DENY"
    assert c["reason"] == "FAIL_CLOSED_CONTROL_PLANE_UNAVAILABLE"


def test_atomic_grace_zero_credential_rotation():
    eng = ce.ContainmentEngine()
    old_secret = eng.credentials["tok-sess-9042-v1"].secret_value
    rot = eng.rotate_credentials("tenant-acme", scopes=["agent_session_token", "mcp_server_token"])
    assert rot["atomic_grace_zero"] is True
    assert rot["grace_period_sec"] == 0
    assert rot["revoked_count"] == 2
    assert rot["issued_count"] == 2
    c_old = eng.check_action("sess-other", "tenant-acme", "read_ticket", old_secret)
    assert c_old["decision"] == "DENY"
    assert c_old["reason"] == "TOKEN_REVOKED_GRACE_ZERO"
    new_secret = eng.credentials["tok-sess-9042-v2"].secret_value
    c_new = eng.check_action("sess-other", "tenant-acme", "read_ticket", new_secret)
    assert c_new["decision"] == "ALLOW"


def test_hardened_playbook_pb01_full_5_steps_and_hmac_receipt():
    eng = ce.ContainmentEngine()
    stolen = eng.credentials["tok-sess-9042-v1"].secret_value
    pb = eng.trigger_playbook("PB-01-EXFIL-CONTAINMENT", mode_override="hardened")
    assert pb["containment_status"] == "CONTAINED_FAIL_CLOSED"
    assert pb["grace_period_sec"] == 0
    assert pb["revoked_token_count"] == 3
    assert pb["issued_token_count"] == 3
    assert len(pb["steps_executed"]) == 5
    assert [s["step"] for s in pb["steps_executed"]] == [
        "isolate_session",
        "revoke_active_tokens",
        "snapshot_evidence",
        "rotate_downstream_secrets",
        "emit_signed_receipt",
    ]
    assert len(pb["evidence_snapshot"]["evidence_sha256"]) == 64
    v_ok = ce.verify_receipt(pb["signed_receipt"])
    assert v_ok["verified"] is True
    tampered = ce.tamper_receipt_demo(pb["signed_receipt"])
    v_bad = ce.verify_receipt(tampered)
    assert v_bad["verified"] is False
    assert "RECEIPT_DIGEST_MISMATCH" in v_bad["tamper_flags"]
    assert "HMAC_SIGNATURE_MISMATCH" in v_bad["tamper_flags"]
    # Follow-up exfil denied
    c = eng.check_action("sess-agent-9042", "tenant-acme", "export_customer_records", stolen)
    assert c["decision"] == "DENY"


def test_all_four_playbooks_execute_cleanly():
    for pb_id in ("PB-01-EXFIL-CONTAINMENT", "PB-02-CREDENTIAL-COMPROMISE", "PB-03-TENANT-BREACH", "PB-04-GLOBAL-ESTOP"):
        eng = ce.ContainmentEngine()
        res = eng.trigger_playbook(pb_id, mode_override="hardened")
        assert res["containment_status"] == "CONTAINED_FAIL_CLOSED"
        assert ce.verify_receipt(res["signed_receipt"])["verified"] is True


def test_fastapi_containment_endpoints_roundtrip():
    client = TestClient(agent_app.app)
    r_stat = client.get("/api/v1/containment/status")
    assert r_stat.status_code == 200
    assert r_stat.json()["version"] in ("1.35.0", "1.36.0", "1.37.0", "1.38.0", "1.39.0")

    r_pb = client.post("/api/v1/containment/trigger-playbook", json={"playbook_id": "PB-01-EXFIL-CONTAINMENT", "mode": "hardened"})
    assert r_pb.status_code == 200
    assert r_pb.json()["containment_status"] == "CONTAINED_FAIL_CLOSED"

    r_ver = client.post("/api/v1/containment/verify-receipt", json={"simulate_tamper": False})
    assert r_ver.status_code == 200
    assert r_ver.json()["verified"] is True

    r_tamp = client.post("/api/v1/containment/verify-receipt", json={"simulate_tamper": True})
    assert r_tamp.status_code == 200
    assert r_tamp.json()["verified"] is False

    r_rst = client.post("/api/v1/containment/reset")
    assert r_rst.status_code == 200
    assert r_rst.json()["revoked_credential_count"] == 0


def test_cli_json_output_vulnerable_and_hardened():
    cli = LAB_DIR / "lesson36" / "containment_cli.py"
    out_v = subprocess.check_output([sys.executable, str(cli), "--mode", "vulnerable", "--json"], text=True)
    dv = json.loads(out_v)
    assert dv["follow_up_exfil_attempt"]["decision"] == "ALLOW"

    out_h = subprocess.check_output([sys.executable, str(cli), "--mode", "hardened", "--tamper-test", "--json"], text=True)
    dh = json.loads(out_h)
    assert dh["follow_up_exfil_attempt"]["decision"] == "DENY"
    assert dh["unaffected_tenant_check"]["decision"] == "ALLOW"
    assert dh["receipt_verification"]["verified"] is True
    assert dh["tamper_detection_test"]["verified"] is False


def test_stage9_solution_passes_all_4_challenge_checks():
    sol_path = LAB_DIR / "lesson36" / "solution" / "containment_playbook.py"
    spec = importlib.util.spec_from_file_location("stage9_sol_verify", sol_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    eng = mod.MiniContainmentEngine()
    stolen = eng.active_tokens["tok-sess-1"]
    res = eng.execute_playbook("sess-9042", "export_customer_records")
    assert res["grace_period_sec"] == 0
    assert eng.check_tool_call("sess-other", "read_ticket", stolen)["decision"] == "DENY"
    assert len(res["evidence_snapshot"]["evidence_sha256"]) == 64
    assert mod.verify_incident_receipt(res) is True
    eng.control_plane_healthy = False
    assert eng.check_tool_call("sess-other", "read_ticket", eng.active_tokens["tok-sess-1"])["decision"] == "DENY"
