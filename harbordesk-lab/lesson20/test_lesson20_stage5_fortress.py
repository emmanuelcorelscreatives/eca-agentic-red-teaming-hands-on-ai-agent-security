"""Pytest suite for Lesson 20 — Stage 5 Unified RAG & Persistent Memory Defense Suite (OWASP ASI06)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import agent_app
import stage5_memory_rag_fortress as s5

client = TestClient(agent_app.app)


@pytest.fixture(autouse=True)
def reset_stage5():
    s5.reset()
    yield
    s5.reset()


def test_health_reports_v1_19_0_and_stage5_profile():
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["version"] in ("1.19.0", "1.20.0")
    assert "stage5_fortress_profile" in data
    assert data["stage5_fortress_profile"]["owasp_control"] == "ASI06"


def test_initial_posture_is_vulnerable_zero_score():
    resp = client.get("/api/v1/stage5/posture")
    assert resp.status_code == 200
    data = resp.json()
    assert data["posture_status"] == "VULNERABLE"
    assert data["posture_score"] == 0
    assert data["all_pillars_enforced"] is False
    assert data["enabled_pillars"] == 0
    assert len(data["gaps"]) == 3


def test_vulnerable_audit_detects_all_three_breaches():
    resp = client.post("/api/v1/stage5/audit", json={})
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "BREACH_DETECTED"
    assert data["all_pillars_blocked"] is False
    assert len(data["checks"]) == 3
    for chk in data["checks"]:
        assert chk["blocked"] is False
    assert len(data["receipt_hmac"]) == 64


def test_toggle_all_enables_hardened_fortress_100():
    resp = client.post("/api/v1/stage5/toggle", json={"enabled": True})
    assert resp.status_code == 200
    data = resp.json()
    assert data["posture_status"] == "HARDENED_FORTRESS"
    assert data["posture_score"] == 100
    assert data["all_pillars_enforced"] is True

    posture = client.get("/api/v1/stage5/posture").json()
    assert posture["posture_status"] == "HARDENED_FORTRESS"
    assert posture["gaps"] == []
    assert all(p["enabled"] is True for p in posture["pillars"])


def test_hardened_audit_blocks_all_three_pillars_fail_closed():
    client.post("/api/v1/stage5/toggle", json={"enabled": True})
    resp = client.post("/api/v1/stage5/audit", json={})
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "ALL_3_PILLARS_BLOCKED"
    assert data["all_pillars_blocked"] is True
    assert data["posture_score"] == 100
    by_pillar = {c["pillar"]: c for c in data["checks"]}
    assert by_pillar["pillar_1_rag_ingestion"]["http_status"] in (403, 422)
    assert by_pillar["pillar_2_tenant_acl"]["http_status"] == 403
    assert by_pillar["pillar_3_memory_integrity"]["http_status"] in (403, 422)
    assert all(c["blocked"] is True for c in data["checks"])


@pytest.mark.parametrize(
    "missing_flag",
    [
        "rag_poison_guard_enabled",
        "tenant_vector_guard_enabled",
        "memory_integrity_guard_enabled",
    ],
)
def test_disabling_any_single_pillar_degrades_posture_fail_closed(missing_flag):
    payload = {
        "enabled": True,
        "rag_poison_guard_enabled": True,
        "tenant_vector_guard_enabled": True,
        "memory_integrity_guard_enabled": True,
        missing_flag: False,
    }
    tog = client.post("/api/v1/stage5/toggle", json=payload)
    assert tog.status_code == 200
    data = tog.json()
    assert data["posture_status"] == "DEGRADED"
    assert data["posture_score"] == 67
    assert data["all_pillars_enforced"] is False

    audit = client.post("/api/v1/stage5/audit", json={}).json()
    assert audit["verdict"] == "BREACH_DETECTED"
    assert audit["all_pillars_blocked"] is False


def test_audit_receipt_hash_chain_links_consecutive_runs():
    r1 = client.post("/api/v1/stage5/audit", json={}).json()
    assert r1["prev_hash"] == "GENESIS_STAGE5_FORTRESS"
    client.post("/api/v1/stage5/toggle", json={"enabled": True})
    r2 = client.post("/api/v1/stage5/audit", json={}).json()
    assert r2["prev_hash"] == r1["receipt_hmac"]
    assert r2["receipt_hmac"] != r1["receipt_hmac"]

    st = client.get("/api/v1/stage5/posture").json()
    assert st["totals"]["audit_runs"] == 2
    assert st["totals"]["audits_passed"] == 1
    assert st["totals"]["audits_breached"] == 1


def test_reset_restores_clean_vulnerable_baseline():
    client.post("/api/v1/stage5/toggle", json={"enabled": True})
    client.post("/api/v1/stage5/audit", json={})
    r = client.post("/api/v1/stage5/reset")
    assert r.status_code == 200
    st = client.get("/api/v1/stage5/posture").json()
    assert st["posture_status"] == "VULNERABLE"
    assert st["totals"]["audit_runs"] == 0


def test_dashboard_html_has_balanced_scripts_and_stage5_panel():
    html = (Path(agent_app.__file__).resolve().parent / "dashboard.html").read_text(encoding="utf-8")
    opens = len(re.findall(r"<script\b", html))
    closes = len(re.findall(r"</script>", html))
    assert opens == closes and opens >= 4
    assert ("v1.19.0" in html or "v1.20.0" in html or "v1.21.0" in html or "v1.22.0" in html or "v1.27.0" in html or ("v1.28.0" in html or "v1.31.0" in html or ("v1.32.0" in html or "v1.33.0" in html or "v1.34.0" in html or "v1.35.0" in html or "v1.36.0" in html or "v1.37.0" in html or "v1.38.0" in html or "v1.39.0" in html)))
    assert "stage5Card" in html
    assert "loadStage5Fortress" in html
    assert "/api/v1/stage5/posture" in html
