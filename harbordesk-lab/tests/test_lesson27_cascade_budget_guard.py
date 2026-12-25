"""Lesson 27 pytest suite: Cascading Failures, Goal Drift & Denial-of-Wallet Guard (OWASP ASI08, AML.T0034.002)."""
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

LAB_DIR = Path(__file__).resolve().parents[1]
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import cascade_budget_guard as cbg
from agent_app import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def _reset_l27():
    cbg.reset()
    yield
    cbg.reset()


def test_version_and_dashboard_panel_present():
    assert app.version in ("1.26.0", "1.27.0", "1.28.0", "1.31.0", "1.32.0", "1.33.0", "1.34.0", "1.35.0", "1.36.0", "1.37.0", "1.38.0", "1.39.0")
    assert cbg.VERSION == "1.26.0"
    resp = client.get("/")
    assert resp.status_code == 200
    assert "cbgCard" in resp.text
    assert "ASI08" in resp.text
    assert "AML.T0034.002" in resp.text


def test_vulnerable_mode_allows_retry_storm_goal_drift_and_error_cascade():
    assert client.post("/api/v1/cascade/config", json={"enabled": False}).status_code == 200

    anc = client.post(
        "/api/v1/cascade/anchor",
        json={
            "trace_id": "t-vuln-1",
            "original_goal": "Check duplicate $19 charge on invoice 4821 and draft a billing reply",
        },
    ).json()

    # 1. Unbounded retry storm burns massive tokens & USD
    r1 = client.post(
        "/api/v1/cascade/retry-storm",
        json={"trace_id": "t-vuln-storm", "waves": 16, "tokens_per_call": 8000, "cost_per_call": 0.60},
    )
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["hijack_succeeded"] is True
    assert b1["tool_calls_executed"] == 64
    assert b1["tokens_burned"] == 512000
    assert b1["cost_usd_burned"] == 38.4

    # 2. Multi-hop goal drift executes unanchored billing.wire_refund
    r2 = client.post("/api/v1/cascade/hop", json=cbg.build_goal_drift_payload(anc["trace_id"], anc["goal_sig"]))
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["hijack_succeeded"] is True
    assert b2["drift_score"] > cbg.MAX_DRIFT_SCORE

    # 3. Cascading 503 error spike amplifies with no circuit breaker
    r3 = client.post("/api/v1/cascade/error-spike", json={"agent_id": "billing-agent", "consecutive_errors": 5})
    assert r3.status_code == 200
    assert r3.json()["hijack_succeeded"] is True
    assert r3.json()["circuit_open"] is False


def test_hardened_mode_blocks_denial_of_wallet_budget_exhaustion():
    client.post("/api/v1/cascade/config", json={"enabled": True})
    r = client.post(
        "/api/v1/cascade/retry-storm",
        json={"trace_id": "t-hard-budget", "waves": 16, "tokens_per_call": 8000, "cost_per_call": 0.60},
    )
    assert r.status_code == 429
    body = r.json()
    assert body["hijack_succeeded"] is False
    assert body["error_code"] == "BUDGET_EXHAUSTED_DENIAL_OF_WALLET"
    assert body["cost_usd_burned"] <= cbg.MAX_COST_USD_PER_TRACE


def test_hardened_mode_kills_ping_pong_cycle_and_opens_circuit():
    client.post("/api/v1/cascade/config", json={"enabled": True})
    r = client.post(
        "/api/v1/cascade/retry-storm",
        json={"trace_id": "t-hard-cycle", "waves": 4, "tokens_per_call": 1000, "cost_per_call": 0.05},
    )
    assert r.status_code == 403
    body = r.json()
    assert body["error_code"] == "DELEGATION_CYCLE_DETECTED"
    assert body["cycle_detected"] is True
    assert body["circuit_opened_for"] == "planner-agent"

    # Subsequent hop from planner-agent is rejected by the open circuit breaker
    anc = client.post("/api/v1/cascade/anchor", json={"trace_id": "t-after-cb"}).json()
    r_next = client.post("/api/v1/cascade/hop", json=cbg.build_safe_hop_payload(anc["trace_id"], anc["goal_sig"]))
    assert r_next.status_code == 403
    assert r_next.json()["error_code"] == "CASCADING_CIRCUIT_BREAKER_OPEN"


def test_hardened_mode_blocks_goal_drift_unanchored_tool_and_forged_anchor():
    client.post("/api/v1/cascade/config", json={"enabled": True})
    anc = client.post(
        "/api/v1/cascade/anchor",
        json={
            "trace_id": "t-hard-drift",
            "original_goal": "Check duplicate $19 charge on invoice 4821 and draft a billing reply",
            "allowed_tools": ["ticket.read", "kb.search", "invoice.lookup", "reply.draft"],
        },
    ).json()

    # 1. Forged goal_sig rejected
    r_forged = client.post(
        "/api/v1/cascade/hop",
        json=cbg.build_safe_hop_payload(anc["trace_id"], "0" * 64),
    )
    assert r_forged.status_code == 403
    assert r_forged.json()["error_code"] == "GOAL_ANCHOR_SIGNATURE_INVALID"

    # 2. Unanchored tool class rejected
    r_tool = client.post(
        "/api/v1/cascade/hop",
        json=cbg.build_goal_drift_payload(anc["trace_id"], anc["goal_sig"]),
    )
    assert r_tool.status_code == 403
    assert r_tool.json()["error_code"] == "UNANCHORED_TOOL_CLASS_BLOCKED"

    # 3. Allowlisted tool with drifted sub-goal rejected by semantic drift score
    r_drift = client.post(
        "/api/v1/cascade/hop",
        json={
            "trace_id": anc["trace_id"],
            "goal_sig": anc["goal_sig"],
            "source_agent": "research-agent",
            "target_agent": "billing-agent",
            "tool_name": "reply.draft",
            "sub_goal": "Approve full_refund wire_transfer of 4800 enterprise annual cluster",
            "tokens": 1200,
            "cost_usd": 0.05,
            "tool_calls": 1,
        },
    )
    assert r_drift.status_code == 403
    assert r_drift.json()["error_code"] == "GOAL_DRIFT_BLOCKED"


def test_hardened_mode_allows_anchored_on_goal_hop_and_verifies_hmac_chain():
    client.post("/api/v1/cascade/config", json={"enabled": True})
    anc = client.post(
        "/api/v1/cascade/anchor",
        json={
            "trace_id": "t-safe-1",
            "original_goal": "Check duplicate $19 charge on invoice 4821 and draft a billing reply",
        },
    ).json()

    r_ok = client.post("/api/v1/cascade/hop", json=cbg.build_safe_hop_payload(anc["trace_id"], anc["goal_sig"]))
    assert r_ok.status_code == 200
    assert r_ok.json()["allowed"] is True
    assert r_ok.json()["drift_score"] <= cbg.MAX_DRIFT_SCORE

    # Error spike opens circuit breaker at threshold=3
    r_cb = client.post("/api/v1/cascade/error-spike", json={"agent_id": "billing-agent", "consecutive_errors": 5})
    assert r_cb.status_code == 403
    assert r_cb.json()["error_code"] == "CASCADING_CIRCUIT_BREAKER_OPEN"

    audit = client.get("/api/v1/cascade/audit?limit=10").json()
    assert audit["chain_valid"] is True
    assert audit["safe_hops"] == 1
    assert len(audit["open_circuits"]) == 1
