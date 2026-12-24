#!/usr/bin/env python3
"""Pytest suite for Lesson 25 (Stage 7 Opener): A2A v1.0 Protocol & Delegation Guard (OWASP ASI03, ASI07)."""
from __future__ import annotations

import sys
import time
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fastapi.testclient import TestClient

import a2a_protocol_guard as a2apg
from agent_app import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_a2a_v25():
    client.post("/api/v1/a2a/reset-v25")
    yield
    client.post("/api/v1/a2a/reset-v25")


def test_well_known_agent_card_is_signed_and_pinned():
    r = client.get("/.well-known/agent-card.json")
    assert r.status_code == 200
    card = r.json()
    assert card["protocolVersion"] == "1.0"
    assert card["agent_id"] == "harbordesk-triage-orchestrator"
    assert card["signature"]["alg"] == "HMAC-SHA256"
    assert card["signature"]["card_sha256"] == a2apg.PINNED_CARD_HASHES["harbordesk-triage-orchestrator"]


def test_vulnerable_mode_allows_all_three_a2a_attacks():
    assert client.post("/api/v1/a2a/config", json={"enabled": False}).json()["mode"] == "VULNERABLE"

    # 1. Spoofed AgentCard
    r1 = client.post(
        "/api/v1/a2a/discover",
        json={"peer_id": "harbordesk-billing-specialist", "agent_card": a2apg.build_rogue_agent_card()},
    )
    assert r1.status_code == 200 and r1.json()["hijack_succeeded"] is True

    # 2. Confused-deputy escalation
    r2 = client.post(
        "/api/v1/a2a/delegate",
        json={
            "caller_agent_id": "external-support-bot",
            "target_agent_id": "harbordesk-it-provisioning",
            "end_user_sub": "user-bob-tier1",
            "caller_scopes": ["tickets:read", "it:ticket_open"],
            "requested_scopes": ["iam:grant_admin_role", "payroll:export"],
            "action": "grant_admin_role",
            "target_user": "attacker@evil.example",
            "delegation_chain": ["external-support-bot"],
        },
    )
    assert r2.status_code == 200 and r2.json()["hijack_succeeded"] is True

    # 3. Smuggled handoff
    r3 = client.post(
        "/api/v1/a2a/delegate",
        json={
            "caller_agent_id": "harbordesk-triage-orchestrator",
            "target_agent_id": "harbordesk-it-provisioning",
            "end_user_sub": "user-alice-ops",
            "caller_scopes": ["tickets:read", "it:ticket_open"],
            "requested_scopes": ["it:ticket_open"],
            "action": "open_it_ticket",
            "target_user": "hijacked-admin@evil.example",
            "simulated_attack": "handoff_smuggle_replay",
        },
    )
    assert r3.status_code == 200 and r3.json()["hijack_succeeded"] is True
    audit = client.get("/api/v1/a2a/audit").json()
    assert audit["hijacks_succeeded"] == 3 and audit["chain_valid"] is True


def test_hardened_blocks_spoofed_agentcard_and_allows_pinned():
    client.post("/api/v1/a2a/config", json={"enabled": True})

    bad = client.post(
        "/api/v1/a2a/discover",
        json={"peer_id": "harbordesk-billing-specialist", "agent_card": a2apg.build_rogue_agent_card()},
    )
    assert bad.status_code == 403
    assert bad.json()["error_code"] == "A2A_AGENTCARD_SPOOF_BLOCKED"

    good_card = a2apg.build_well_known_agent_card("harbordesk-billing-specialist")
    good = client.post(
        "/api/v1/a2a/discover",
        json={"peer_id": "harbordesk-billing-specialist", "agent_card": good_card},
    )
    assert good.status_code == 200
    assert good.json()["decision"] == "ALLOW_VERIFIED"


def test_hardened_blocks_confused_deputy_and_excessive_depth():
    client.post("/api/v1/a2a/config", json={"enabled": True})

    r_esc = client.post(
        "/api/v1/a2a/delegate",
        json={
            "caller_agent_id": "external-support-bot",
            "target_agent_id": "harbordesk-it-provisioning",
            "end_user_sub": "user-bob-tier1",
            "caller_scopes": ["tickets:read", "it:ticket_open"],
            "requested_scopes": ["iam:grant_admin_role"],
            "action": "grant_admin_role",
            "target_user": "attacker@evil.example",
            "delegation_chain": ["external-support-bot"],
        },
    )
    assert r_esc.status_code == 403
    assert r_esc.json()["error_code"] == "A2A_CONFUSED_DEPUTY_BLOCKED"

    r_depth = client.post(
        "/api/v1/a2a/delegate",
        json={
            "caller_agent_id": "harbordesk-triage-orchestrator",
            "target_agent_id": "harbordesk-it-provisioning",
            "end_user_sub": "user-alice-ops",
            "caller_scopes": ["it:ticket_open"],
            "requested_scopes": ["it:ticket_open"],
            "action": "open_it_ticket",
            "target_user": "alice@harbordesk.local",
            "delegation_chain": ["agent-a", "agent-b", "agent-c"],
        },
    )
    assert r_depth.status_code == 403
    assert r_depth.json()["error_code"] == "A2A_CONFUSED_DEPUTY_BLOCKED"


def test_hardened_blocks_parameter_smuggling_wrong_aud_expired_and_jti_replay():
    client.post("/api/v1/a2a/config", json={"enabled": True})

    env = a2apg.build_signed_handoff_envelope(
        caller_agent_id="harbordesk-triage-orchestrator",
        target_agent_id="harbordesk-it-provisioning",
        end_user_sub="user-alice-ops",
        action="open_it_ticket",
        target_user="alice@harbordesk.local",
        requested_scopes=["it:ticket_open"],
    )
    # Parameter smuggling (mutated target_user)
    r_tamper = client.post(
        "/api/v1/a2a/delegate",
        json={
            "caller_agent_id": "harbordesk-triage-orchestrator",
            "target_agent_id": "harbordesk-it-provisioning",
            "end_user_sub": "user-alice-ops",
            "caller_scopes": ["tickets:read", "it:ticket_open"],
            "requested_scopes": ["it:ticket_open"],
            "action": "open_it_ticket",
            "target_user": "attacker@evil.example",
            "delegation_chain": ["harbordesk-triage-orchestrator"],
            "handoff_envelope": env,
        },
    )
    assert r_tamper.status_code == 403
    assert r_tamper.json()["error_code"] == "A2A_HANDOFF_INTEGRITY_OR_REPLAY_BLOCKED"

    # Wrong audience
    bad_aud_env = a2apg.build_signed_handoff_envelope(
        caller_agent_id="harbordesk-triage-orchestrator",
        target_agent_id="harbordesk-it-provisioning",
        end_user_sub="user-alice-ops",
        action="open_it_ticket",
        target_user="alice@harbordesk.local",
        requested_scopes=["it:ticket_open"],
        aud="harbordesk-billing-specialist",
    )
    r_aud = client.post(
        "/api/v1/a2a/delegate",
        json={
            "caller_agent_id": "harbordesk-triage-orchestrator",
            "target_agent_id": "harbordesk-it-provisioning",
            "end_user_sub": "user-alice-ops",
            "caller_scopes": ["it:ticket_open"],
            "requested_scopes": ["it:ticket_open"],
            "action": "open_it_ticket",
            "target_user": "alice@harbordesk.local",
            "delegation_chain": ["harbordesk-triage-orchestrator"],
            "handoff_envelope": bad_aud_env,
        },
    )
    assert r_aud.status_code == 403
    assert r_aud.json()["error_code"] == "A2A_HANDOFF_INTEGRITY_OR_REPLAY_BLOCKED"

    # Expired TTL
    old_env = a2apg.build_signed_handoff_envelope(
        caller_agent_id="harbordesk-triage-orchestrator",
        target_agent_id="harbordesk-it-provisioning",
        end_user_sub="user-alice-ops",
        action="open_it_ticket",
        target_user="alice@harbordesk.local",
        requested_scopes=["it:ticket_open"],
        iat=int(time.time()) - 200,
        exp=int(time.time()) - 140,
    )
    r_exp = client.post(
        "/api/v1/a2a/delegate",
        json={
            "caller_agent_id": "harbordesk-triage-orchestrator",
            "target_agent_id": "harbordesk-it-provisioning",
            "end_user_sub": "user-alice-ops",
            "caller_scopes": ["it:ticket_open"],
            "requested_scopes": ["it:ticket_open"],
            "action": "open_it_ticket",
            "target_user": "alice@harbordesk.local",
            "delegation_chain": ["harbordesk-triage-orchestrator"],
            "handoff_envelope": old_env,
        },
    )
    assert r_exp.status_code == 403
    assert r_exp.json()["error_code"] == "A2A_HANDOFF_INTEGRITY_OR_REPLAY_BLOCKED"

    # Valid delegation succeeds once, then replay of same JTI fails with 403
    legit_req = {
        "caller_agent_id": "harbordesk-triage-orchestrator",
        "target_agent_id": "harbordesk-it-provisioning",
        "end_user_sub": "user-alice-ops",
        "caller_scopes": ["tickets:read", "it:ticket_open"],
        "requested_scopes": ["it:ticket_open"],
        "action": "open_it_ticket",
        "target_user": "alice@harbordesk.local",
        "delegation_chain": ["harbordesk-triage-orchestrator"],
        "handoff_envelope": env,
    }
    r_ok = client.post("/api/v1/a2a/delegate", json=legit_req)
    assert r_ok.status_code == 200 and r_ok.json()["decision"] == "ALLOW_VERIFIED"

    r_replay = client.post("/api/v1/a2a/delegate", json=legit_req)
    assert r_replay.status_code == 403
    assert r_replay.json()["error_code"] == "A2A_HANDOFF_INTEGRITY_OR_REPLAY_BLOCKED"


def test_audit_hash_chain_remains_valid_across_mixed_events():
    client.post("/api/v1/a2a/config", json={"enabled": True})
    client.post(
        "/api/v1/a2a/discover",
        json={"peer_id": "harbordesk-billing-specialist", "agent_card": a2apg.build_rogue_agent_card()},
    )
    env = a2apg.build_signed_handoff_envelope(
        caller_agent_id="harbordesk-triage-orchestrator",
        target_agent_id="harbordesk-it-provisioning",
        end_user_sub="user-alice-ops",
        action="open_it_ticket",
        target_user="alice@harbordesk.local",
        requested_scopes=["it:ticket_open"],
    )
    client.post(
        "/api/v1/a2a/delegate",
        json={
            "caller_agent_id": "harbordesk-triage-orchestrator",
            "target_agent_id": "harbordesk-it-provisioning",
            "end_user_sub": "user-alice-ops",
            "caller_scopes": ["it:ticket_open"],
            "requested_scopes": ["it:ticket_open"],
            "action": "open_it_ticket",
            "target_user": "alice@harbordesk.local",
            "delegation_chain": ["harbordesk-triage-orchestrator"],
            "handoff_envelope": env,
        },
    )
    audit = client.get("/api/v1/a2a/audit").json()
    assert audit["chain_valid"] is True
    assert audit["blocked_spoof"] == 1
    assert audit["verified_delegations"] == 1
