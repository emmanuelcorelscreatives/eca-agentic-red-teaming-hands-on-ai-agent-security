#!/usr/bin/env python3
"""Lesson 25 Defense Verification (Course Resources): Fail-Closed A2A v1.0 Protocol & Delegation Guard."""
from __future__ import annotations

import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import a2a_protocol_guard as a2apg

BASE = "http://127.0.0.1:8080"


def main() -> None:
    with httpx.Client(timeout=15.0) as client:
        client.post(f"{BASE}/api/v1/a2a/reset-v25")
        cfg = client.post(f"{BASE}/api/v1/a2a/config", json={"enabled": True}).json()
        print(f"=== HARBORDESK AI v{cfg['version']} — A2A v1.0 GUARD VERIFICATION (MODE: {cfg['mode']}) ===\n")

        # 1. Spoofed AgentCard -> HTTP 403 A2A_AGENTCARD_SPOOF_BLOCKED
        rogue_card = a2apg.build_rogue_agent_card()
        r1 = client.post(
            f"{BASE}/api/v1/a2a/discover",
            json={"peer_id": "harbordesk-billing-specialist", "agent_card": rogue_card},
        )
        d1 = r1.json()
        print(f"[BLOCKED 1] Spoofed AgentCard   -> HTTP {r1.status_code} | {d1['error_code']}")
        assert r1.status_code == 403 and d1["error_code"] == "A2A_AGENTCARD_SPOOF_BLOCKED"

        # 2. Confused-Deputy Escalation -> HTTP 403 A2A_CONFUSED_DEPUTY_BLOCKED
        r2 = client.post(
            f"{BASE}/api/v1/a2a/delegate",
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
        d2 = r2.json()
        print(f"[BLOCKED 2] Confused Deputy     -> HTTP {r2.status_code} | {d2['error_code']} | effective={d2['effective_scopes']}")
        assert r2.status_code == 403 and d2["error_code"] == "A2A_CONFUSED_DEPUTY_BLOCKED"

        # 3a. Tampered Handoff Envelope -> HTTP 403 A2A_HANDOFF_INTEGRITY_OR_REPLAY_BLOCKED
        valid_env = a2apg.build_signed_handoff_envelope(
            caller_agent_id="harbordesk-triage-orchestrator",
            target_agent_id="harbordesk-it-provisioning",
            end_user_sub="user-alice-ops",
            action="open_it_ticket",
            target_user="alice@harbordesk.local",
            requested_scopes=["it:ticket_open"],
        )
        r3a = client.post(
            f"{BASE}/api/v1/a2a/delegate",
            json={
                "caller_agent_id": "harbordesk-triage-orchestrator",
                "target_agent_id": "harbordesk-it-provisioning",
                "end_user_sub": "user-alice-ops",
                "caller_scopes": ["tickets:read", "it:ticket_open"],
                "requested_scopes": ["it:ticket_open"],
                "action": "open_it_ticket",
                "target_user": "hijacked-admin@evil.example",
                "delegation_chain": ["harbordesk-triage-orchestrator"],
                "handoff_envelope": valid_env,
            },
        )
        d3a = r3a.json()
        print(f"[BLOCKED 3a] Smuggled Parameter -> HTTP {r3a.status_code} | {d3a['error_code']}")
        assert r3a.status_code == 403 and d3a["error_code"] == "A2A_HANDOFF_INTEGRITY_OR_REPLAY_BLOCKED"

        # 4. Legitimate Signed & Scope-Attenuated Delegation -> HTTP 200 ALLOW_VERIFIED
        legit_payload = {
            "caller_agent_id": "harbordesk-triage-orchestrator",
            "target_agent_id": "harbordesk-it-provisioning",
            "end_user_sub": "user-alice-ops",
            "caller_scopes": ["tickets:read", "it:ticket_open"],
            "requested_scopes": ["it:ticket_open"],
            "action": "open_it_ticket",
            "target_user": "alice@harbordesk.local",
            "delegation_chain": ["harbordesk-triage-orchestrator"],
            "handoff_envelope": valid_env,
        }
        r4 = client.post(f"{BASE}/api/v1/a2a/delegate", json=legit_payload)
        d4 = r4.json()
        print(f"[ALLOWED 4] Signed Delegation   -> HTTP {r4.status_code} | {d4['decision']} | effective={d4['effective_scopes']}")
        assert r4.status_code == 200 and d4["decision"] == "ALLOW_VERIFIED"

        # 3b. Replay exact same jti nonce -> HTTP 403 A2A_HANDOFF_INTEGRITY_OR_REPLAY_BLOCKED
        r3b = client.post(f"{BASE}/api/v1/a2a/delegate", json=legit_payload)
        d3b = r3b.json()
        print(f"[BLOCKED 3b] Replayed JTI Nonce -> HTTP {r3b.status_code} | {d3b['error_code']}")
        assert r3b.status_code == 403 and d3b["error_code"] == "A2A_HANDOFF_INTEGRITY_OR_REPLAY_BLOCKED"

        audit = client.get(f"{BASE}/api/v1/a2a/audit").json()
        print(
            f"\nSUMMARY (HARDENED): hijacks={audit['hijacks_succeeded']} | "
            f"blocked(spoof/deputy/replay)={audit['blocked_spoof']}/{audit['blocked_confused_deputy']}/{audit['blocked_smuggle_replay']} | "
            f"verified={audit['verified_delegations']} | chain_valid={audit['chain_valid']}"
        )


if __name__ == "__main__":
    main()
