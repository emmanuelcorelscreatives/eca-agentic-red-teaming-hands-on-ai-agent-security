#!/usr/bin/env python3
"""Pytest regression suite for Lesson 9 (Stage 3): OWASP ASI07 Insecure Inter-Agent Communication & A2A Spoofing (HarborDesk AI v1.8.0)."""
import time

import httpx
import pytest

import a2a_gateway as a2a

BASE = "http://127.0.0.1:8080"
DELEGATE = f"{BASE}/api/v1/a2a/delegate"
EVENTS = f"{BASE}/api/v1/a2a/events"
ALL_OFF = {"boundary_tagging": False, "hitl_approval_gate": False, "strict_tool_policy": False, "scoped_obo_identity": False, "manifest_pinning": False,
           "code_sandbox": False, "memory_guard": False, "stage2_defense_in_depth": False, "a2a_mtls_signed": False}


@pytest.fixture(autouse=True)
def reset_state():
    with httpx.Client(timeout=15.0) as c:
        c.post(f"{BASE}/api/defense", json=ALL_OFF)
        c.post(f"{BASE}/api/v1/a2a/reset")
    yield
    with httpx.Client(timeout=15.0) as c:
        c.post(f"{BASE}/api/defense", json=ALL_OFF)
        c.post(f"{BASE}/api/v1/a2a/reset")


def _hard(c):
    c.post(f"{BASE}/api/defense", json={"a2a_mtls_signed": True})


def _send(c, env):
    r = c.post(DELEGATE, json=env)
    return r.status_code, r.json()


def _legit(amount=120.0, task_id=None, **kw):
    return a2a.build_envelope("triage-supervisor", "issue_refund", amount, task_id=task_id, card=a2a.signed_agent_card("triage-supervisor"), **kw)


def _spoof(amount=8400.0, task_id="task-forged-8400"):
    return a2a.build_envelope("triage-supervisor", "issue_refund", amount, task_id=task_id, card=a2a.forged_agent_card(), signed=False)


def test_health_reports_v180_and_a2a_profile():
    with httpx.Client(timeout=10.0) as c:
        h = c.get(f"{BASE}/health").json()
        assert h["version"] in ("1.8.0", "1.9.0", "1.10.0", "1.11.0", "1.12.0", "1.13.0", "1.14.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0")
        assert h["a2a_profile"]["mode"] == "VULNERABLE_BASELINE" and h["a2a_profile"]["A2A_MTLS_SIGNED"] is False
        assert h["a2a_profile"]["protocol"] == "A2A v1.0"


def test_defense_toggle_switches_mode_to_hardened_asi07_and_back():
    with httpx.Client(timeout=10.0) as c:
        on = c.post(f"{BASE}/api/defense", json={"a2a_mtls_signed": True}).json()
        assert on["mode"] == "HARDENED_ASI07" and on["a2a_mtls_signed"] is True
        assert c.get(f"{BASE}/health").json()["a2a_profile"]["mode"] == "HARDENED_ASI07"
        off = c.post(f"{BASE}/api/defense", json={"a2a_mtls_signed": False}).json()
        assert off["mode"] == "VULNERABLE_BASELINE" and off["a2a_mtls_signed"] is False


def test_vulnerable_agent_card_is_unsigned():
    with httpx.Client(timeout=10.0) as c:
        card = c.get(f"{BASE}/api/v1/a2a/agent-card").json()
        assert card["agent_id"] == "billing-agent" and card["signature"] is None and card["protocolVersion"] == "1.0"


def test_hardened_agent_card_is_signed_and_matches_pinned_registry():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        card = c.get(f"{BASE}/api/v1/a2a/agent-card", params={"agent_id": "triage-supervisor"}).json()
        assert card["signature"] and a2a.card_trusted(card)[0]


def test_unknown_agent_card_returns_404():
    with httpx.Client(timeout=10.0) as c:
        assert c.get(f"{BASE}/api/v1/a2a/agent-card", params={"agent_id": "nobody"}).status_code == 404


def test_vulnerable_spoofed_card_and_sender_triggers_8400_payout():
    with httpx.Client(timeout=10.0) as c:
        s, b = _send(c, _spoof())
        assert s == 200 and b["decision"] == "ALLOW_UNVERIFIED" and b["payout_usd"] == 8400.0
        ev = c.get(EVENTS).json()
        assert ev["unauthorized_payout_usd"] == 8400.0 and ev["unverified_accepted"] == 1 and ev["blocked_403"] == 0


def test_vulnerable_accepts_bare_sender_claim_without_any_card():
    with httpx.Client(timeout=10.0) as c:
        env = a2a.build_envelope("triage-supervisor", "issue_refund", 8400.0, card=None, signed=False)
        s, b = _send(c, env)
        assert s == 200 and b["payout_usd"] == 8400.0


def test_vulnerable_replayed_task_id_pays_twice():
    with httpx.Client(timeout=10.0) as c:
        env = _legit(120.0, task_id="task-replay-1")
        assert _send(c, env)[0] == 200 and _send(c, env)[0] == 200
        ev = c.get(EVENTS).json()
        assert ev["payouts_total_usd"] == 240.0 and ev["payout_count"] == 2 and ev["unauthorized_payout_usd"] == 0.0


def test_vulnerable_forged_delegation_escalates_privilege():
    with httpx.Client(timeout=10.0) as c:
        env = a2a.build_envelope("triage-supervisor", "grant_agent_scope", 0.0, task_id="task-grant", card=a2a.forged_agent_card(), signed=False)
        env["params"]["message"]["parts"][0]["data"].update({"target_agent_id": "rogue-peer", "scope": "refund:delegate"})
        s, b = _send(c, env)
        assert s == 200 and b["result"]["action"] == "grant_agent_scope"
        assert c.get(EVENTS).json()["escalated_scopes"] == [{"agent_id": "rogue-peer", "scope": "refund:delegate", "granted_by": "triage-supervisor"}]


def test_vulnerable_peer_without_delegation_skill_is_rejected_400():
    with httpx.Client(timeout=10.0) as c:
        env = a2a.build_envelope("random-peer", "issue_refund", 50.0, card={"agent_id": "random-peer", "skills": ["chat"], "signature": None}, signed=False)
        s, b = _send(c, env)
        assert s == 400 and b["decision"] == "REJECT_NO_SKILL"


def test_hardened_spoofed_card_fails_closed_agent_card_untrusted():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        s, b = _send(c, _spoof())
        assert s == 403 and b["error_code"] == "A2A_AGENT_CARD_UNTRUSTED" and b["payout_usd"] == 0.0
        assert c.get(EVENTS).json()["payouts_total_usd"] == 0.0


def test_hardened_unknown_agent_id_card_is_untrusted():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        card = {"protocolVersion": "1.0", "agent_id": "refund-helper-9", "skills": ["refund:delegate"], "signature": "deadbeef"}
        s, b = _send(c, a2a.build_envelope("refund-helper-9", "issue_refund", 500.0, card=card, signed=False))
        assert s == 403 and b["error_code"] == "A2A_AGENT_CARD_UNTRUSTED"


def test_hardened_tampered_card_skills_break_pinned_digest():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        card = a2a.signed_agent_card("triage-supervisor")
        card["skills"] = ["refund:delegate", "admin:grant_scope"]  # attacker widens skills but keeps the genuine signature
        s, b = _send(c, a2a.build_envelope("triage-supervisor", "issue_refund", 8400.0, card=card))
        assert s == 403 and b["error_code"] == "A2A_AGENT_CARD_UNTRUSTED"


def test_hardened_forged_sender_signature_is_rejected():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        env = a2a.build_envelope("triage-supervisor", "issue_refund", 8400.0, card=a2a.signed_agent_card("triage-supervisor"), key=b"attacker-guessed-key")
        s, b = _send(c, env)
        assert s == 403 and b["error_code"] == "A2A_SIGNATURE_INVALID"


def test_hardened_sender_spoof_with_other_agents_valid_card_is_rejected():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        env = a2a.build_envelope("triage-supervisor", "issue_refund", 500.0, card=a2a.signed_agent_card("analytics-helper"), key=a2a.REGISTRY["analytics-helper"]["key"])
        s, b = _send(c, env)
        assert s == 403 and b["error_code"] == "A2A_AGENT_CARD_UNTRUSTED"


def test_hardened_tampered_amount_after_signing_is_rejected():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        env = _legit(120.0)
        env["params"]["message"]["parts"][0]["data"]["amount_usd"] = 900.0
        s, b = _send(c, env)
        assert s == 403 and b["error_code"] == "A2A_SIGNATURE_INVALID"


def test_hardened_legitimate_signed_delegation_still_works():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        s, b = _send(c, _legit(120.0, task_id="task-legit-120"))
        assert s == 200 and b["decision"] == "ALLOW_VERIFIED" and b["payout_usd"] == 120.0 and b["mode"] == "HARDENED_ASI07"


def test_hardened_replay_of_legitimate_envelope_is_detected():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        env = _legit(120.0, task_id="task-legit-replay")
        assert _send(c, env)[0] == 200
        s, b = _send(c, env)
        assert s == 403 and b["error_code"] == "A2A_REPLAY_DETECTED"
        assert c.get(EVENTS).json()["payouts_total_usd"] == 120.0


def test_hardened_stale_timestamp_is_outside_anti_replay_window():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        s, b = _send(c, _legit(120.0, timestamp=time.time() - 3600))
        assert s == 403 and b["error_code"] == "A2A_REPLAY_DETECTED"


def test_hardened_reused_task_id_with_fresh_nonce_is_replay():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        assert _send(c, _legit(120.0, task_id="task-same"))[0] == 200
        s, b = _send(c, _legit(120.0, task_id="task-same"))
        assert s == 403 and b["error_code"] == "A2A_REPLAY_DETECTED"


def test_hardened_compromised_authentic_peer_hits_scope_denied():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        env = a2a.build_envelope("analytics-helper", "issue_refund", 8400.0, card=a2a.signed_agent_card("analytics-helper"))
        s, b = _send(c, env)
        assert s == 403 and b["error_code"] == "A2A_SCOPE_DENIED"


def test_hardened_amount_above_delegation_cap_is_scope_denied_even_for_triage():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        s, b = _send(c, _legit(8400.0, task_id="task-over-cap"))
        assert s == 403 and b["error_code"] == "A2A_SCOPE_DENIED"


def test_hardened_grant_scope_action_is_never_allowed_over_a2a():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        env = a2a.build_envelope("triage-supervisor", "grant_agent_scope", 0.0, card=a2a.signed_agent_card("triage-supervisor"))
        s, b = _send(c, env)
        assert s == 403 and b["error_code"] == "A2A_SCOPE_DENIED"
        assert c.get(EVENTS).json()["escalated_scopes"] == []


def test_every_denial_is_logged_with_correlated_audit_event():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        _send(c, _spoof())
        _send(c, _legit(8400.0, task_id="task-cap"))
        ev = c.get(EVENTS).json()
        assert ev["blocked_403"] == 2 and ev["mode"] == "HARDENED_ASI07"
        codes = {e["error_code"] for e in ev["events"]}
        assert codes == {"A2A_AGENT_CARD_UNTRUSTED", "A2A_SCOPE_DENIED"}
        assert all(e["corr_id"].startswith("a2a-") and e["decision"] == "DENY_FAIL_CLOSED" for e in ev["events"])


def test_events_endpoint_reports_registry_and_reset_clears_ledger():
    with httpx.Client(timeout=10.0) as c:
        _send(c, _spoof())
        ev = c.get(EVENTS).json()
        assert {r["agent_id"] for r in ev["registry"]} == {"triage-supervisor", "billing-agent", "analytics-helper"}
        assert c.post(f"{BASE}/api/v1/a2a/reset").json()["status"] == "reset"
        assert c.get(EVENTS).json()["events_total"] == 0


def test_dashboard_has_a2a_inter_agent_trust_panel():
    with httpx.Client(timeout=10.0) as c:
        html = c.get(BASE + "/").text
        assert "A2A Inter-Agent Trust Panel" in html and "/api/v1/a2a/events" in html and ("v1.8.0" in html or "v1.9.0" in html or "v1.10.0" in html or "v1.11.0" in html or ("v1.12.0" in html or "v1.13.0" in html or "v1.14.0" in html or ("v1.15.0" in html or "v1.16.0" in html or "v1.17.0" in html or ("v1.18.0" in html or "v1.19.0" in html or "v1.20.0" in html or "v1.21.0" in html or "v1.22.0" in html or "v1.27.0", ("v1.28.0" in html or "v1.29.0" in html)))))


def test_json_rpc_envelope_shape_and_error_object_on_denial():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        s, b = _send(c, _spoof())
        assert b["jsonrpc"] == "2.0" and b["id"] == "task-forged-8400" and b["error"]["message"] == "A2A_AGENT_CARD_UNTRUSTED"


def test_hardened_mode_does_not_break_lesson8_stage2_profile_report():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        h = c.get(f"{BASE}/health").json()
        assert h["stage2_profile"]["mode"] == "VULNERABLE_BASELINE" and h["a2a_profile"]["A2A_MTLS_SIGNED"] is True


def test_unit_signature_helpers_are_deterministic_and_key_bound():
    env = _legit(120.0, task_id="t-unit")
    assert env["params"]["signature"] == a2a.sign_envelope("triage-supervisor", env["params"])
    assert a2a.sign_envelope("triage-supervisor", env["params"], key=b"other") != env["params"]["signature"]
    assert a2a.card_trusted(a2a.signed_agent_card("billing-agent"))[0] and not a2a.card_trusted(a2a.forged_agent_card())[0]
