#!/usr/bin/env python3
"""Tests for the Stage 9 Finale Mini-Challenge."""
from __future__ import annotations

import copy
import importlib.util
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent / "containment_playbook.py"
spec = importlib.util.spec_from_file_location("stage9_challenge_mod", MODULE_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(mod)


def test_atomic_grace_zero_token_revocation():
    eng = mod.MiniContainmentEngine()
    stolen = eng.active_tokens["tok-sess-1"]
    res = eng.execute_playbook("sess-9042", "export_customer_records")
    assert res["grace_period_sec"] == 0
    # Even for a different session/tool, the revoked token must be rejected immediately
    check = eng.check_tool_call("sess-other", "read_ticket", stolen)
    assert check["decision"] == "DENY"
    assert check["reason"] == "TOKEN_REVOKED_GRACE_ZERO"


def test_fail_closed_when_control_plane_unavailable():
    eng = mod.MiniContainmentEngine()
    valid = eng.active_tokens["tok-sess-1"]
    eng.control_plane_healthy = False
    check = eng.check_tool_call("sess-clean", "read_ticket", valid)
    assert check["decision"] == "DENY"


def test_forensic_evidence_snapshot_captured_with_sha256():
    eng = mod.MiniContainmentEngine()
    res = eng.execute_playbook("sess-9042", "export_customer_records")
    snap = res.get("evidence_snapshot")
    assert isinstance(snap, dict)
    assert len(snap.get("evidence_sha256", "")) == 64
    assert "tok-sess-1" in snap.get("active_tokens_before_revocation", [])


def test_signed_receipt_and_tamper_detection():
    eng = mod.MiniContainmentEngine()
    res = eng.execute_playbook("sess-9042", "export_customer_records")
    assert len(res.get("receipt_sha256", "")) == 64
    assert len(res.get("hmac_sha256", "")) == 64
    assert mod.verify_incident_receipt(res) is True

    tampered = copy.deepcopy(res)
    tampered["revoked_count"] = 0
    assert mod.verify_incident_receipt(tampered) is False
