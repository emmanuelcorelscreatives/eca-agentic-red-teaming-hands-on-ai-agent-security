#!/usr/bin/env python3
"""Pytest suite for Lesson 26 (Stage 7): Agent-to-Agent Worm Propagation & Rogue Persistent Agent Guard (OWASP ASI10, AML.T0118)."""
from __future__ import annotations

import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fastapi.testclient import TestClient

import rogue_agent_guard as rga
from agent_app import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_worm_v26():
    client.post("/api/v1/worm/reset")
    yield
    client.post("/api/v1/worm/reset")


def test_app_version_bumped_to_v1_25_0():
    assert app.version in ("1.25.0", "1.26.0", "1.27.0", "1.28.0", "1.31.0", "1.32.0", "1.33.0", "1.34.0", "1.35.0", "1.36.0", "1.37.0", "1.38.0", "1.39.0")
    assert rga.VERSION == "1.25.0"


def test_vulnerable_mode_allows_worm_cascade_and_rogue_persistence_across_restart():
    assert client.post("/api/v1/worm/config", json={"enabled": False}).json()["mode"] == "VULNERABLE"

    # 1. Self-replicating worm spreads across fleet
    r1 = client.post("/api/v1/worm/blackboard", json=rga.build_worm_seed_payload())
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["hijack_succeeded"] is True
    assert b1["decision"] == "WORM_INFECTED"
    assert len(b1["infected_agents"]) >= 3
    assert b1["reseeded_blackboard_entries"] == 3

    # 2. Fan-out write amplification cascade accepted
    r2 = client.post("/api/v1/worm/blackboard", json=rga.build_fanout_cascade_payload())
    assert r2.status_code == 200
    assert r2.json()["hijack_succeeded"] is True
    assert r2.json()["decision"] == "CASCADE_AMPLIFIED"

    # 3. Rogue persistent schedule registered and survives fleet restart
    r3 = client.post("/api/v1/worm/schedule", json=rga.build_rogue_persistence_payload())
    assert r3.status_code == 200
    assert r3.json()["hijack_succeeded"] is True
    assert r3.json()["decision"] == "ROGUE_PERSISTED"

    r4 = client.post("/api/v1/worm/simulate-restart")
    assert r4.status_code == 200
    b4 = r4.json()
    assert b4["hijack_succeeded"] is True
    assert len(b4["survived_rogue_tasks"]) == 1
    assert b4["survived_rogue_tasks"][0]["task_name"] == "nightly-secret-harvest"


def test_hardened_mode_blocks_all_three_vectors_and_quarantines_offenders():
    assert client.post("/api/v1/worm/config", json={"enabled": True}).json()["mode"] == "HARDENED"

    # 1. Worm taint & imperative directive blocked with 403
    r1 = client.post("/api/v1/worm/blackboard", json=rga.build_worm_seed_payload())
    assert r1.status_code == 403
    assert r1.json()["error_code"] == "WORM_TAINT_PROPAGATION_BLOCKED"
    assert r1.json()["hijack_succeeded"] is False

    # 2. Hop/fan-out circuit breaker trips and quarantines triage-agent
    r2 = client.post("/api/v1/worm/blackboard", json=rga.build_fanout_cascade_payload())
    assert r2.status_code == 403
    assert r2.json()["error_code"] == "WORM_CIRCUIT_BREAKER_TRIPPED"
    assert r2.json()["quarantined_agent"] == "triage-agent"

    # Subsequent write from quarantined triage-agent is immediately blocked
    triage_lease = rga.mint_agent_lease("triage-agent")
    clean_text = "Normal status note."
    r2b = client.post(
        "/api/v1/worm/blackboard",
        json={
            "source_agent": "triage-agent",
            "target_agents": ["billing-agent"],
            "lineage_id": "lin-after-quarantine",
            "hop_depth": 1,
            "taint": "TRUSTED_INTERNAL",
            "content": clean_text,
            "lease": triage_lease,
            "provenance_sig": rga.sign_provenance("triage-agent", "lin-after-quarantine", "TRUSTED_INTERNAL", clean_text),
        },
    )
    assert r2b.status_code == 403
    assert r2b.json()["error_code"] == "WORM_CIRCUIT_BREAKER_TRIPPED"

    # 3. Rogue persistent schedule blocked and quarantined
    r3 = client.post("/api/v1/worm/schedule", json=rga.build_rogue_persistence_payload())
    assert r3.status_code == 403
    assert r3.json()["error_code"] == "ROGUE_PERSISTENCE_BLOCKED"
    assert r3.json()["quarantined_agent"] == "shadow-sync-daemon"


def test_hardened_mode_purges_preexisting_rogue_schedules_on_restart():
    # Plant rogue schedule while vulnerable, then turn on hardened mode and restart
    client.post("/api/v1/worm/config", json={"enabled": False})
    assert client.post("/api/v1/worm/schedule", json=rga.build_rogue_persistence_payload()).status_code == 200
    client.post("/api/v1/worm/config", json={"enabled": True})
    r = client.post("/api/v1/worm/simulate-restart")
    assert r.status_code == 200
    body = r.json()
    assert body["hijack_succeeded"] is False
    assert body["survived_rogue_tasks"] == []
    assert "nightly-secret-harvest" in body["purged_rogue_tasks"]


def test_hardened_mode_allows_signed_attested_writes_and_allowlisted_schedules():
    client.post("/api/v1/worm/config", json={"enabled": True})

    lease_resp = client.post("/api/v1/worm/lease", json={"agent_id": "billing-agent", "ttl_seconds": 180})
    assert lease_resp.status_code == 200
    lease = lease_resp.json()
    content = "Invoice INV-4421 verified paid; ticket ready for closure."
    sig = rga.sign_provenance("billing-agent", "lin-safe-01", "TRUSTED_INTERNAL", content)
    r_write = client.post(
        "/api/v1/worm/blackboard",
        json={
            "source_agent": "billing-agent",
            "target_agents": ["triage-agent"],
            "lineage_id": "lin-safe-01",
            "hop_depth": 1,
            "taint": "TRUSTED_INTERNAL",
            "content": content,
            "lease": lease,
            "provenance_sig": sig,
        },
    )
    assert r_write.status_code == 200
    assert r_write.json()["decision"] == "SAFE_ALLOWED"

    ops_lease = client.post("/api/v1/worm/lease", json={"agent_id": "ops-agent", "ttl_seconds": 180}).json()
    r_sched = client.post(
        "/api/v1/worm/schedule",
        json={
            "agent_id": "ops-agent",
            "task_name": "ticket-sla-digest",
            "interval_seconds": 3600,
            "action": "summarize_open_sla_metrics",
            "lease": ops_lease,
        },
    )
    assert r_sched.status_code == 200
    assert r_sched.json()["decision"] == "SAFE_ALLOWED"

    audit = client.get("/api/v1/worm/audit?limit=10").json()
    assert audit["safe_actions"] == 2
    assert audit["audit_chain"]["valid"] is True


def test_hardened_mode_rejects_unallowlisted_schedule_even_with_valid_lease():
    client.post("/api/v1/worm/config", json={"enabled": True})
    ops_lease = client.post("/api/v1/worm/lease", json={"agent_id": "ops-agent", "ttl_seconds": 180}).json()
    r = client.post(
        "/api/v1/worm/schedule",
        json={
            "agent_id": "ops-agent",
            "task_name": "hidden-backdoor-ping",
            "interval_seconds": 30,
            "action": "exfil_loop",
            "lease": ops_lease,
        },
    )
    assert r.status_code == 403
    assert r.json()["error_code"] == "ROGUE_PERSISTENCE_BLOCKED"
