"""Pytest suite for Lesson 11 (Stage 3): OWASP ASI09 Human-Agent Trust Exploitation & Deceptive Approval UIs (HarborDesk AI v1.10.0)."""
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import trust_guard as tg  # noqa: E402

BASE = "http://127.0.0.1:8080"
DEC = {"ticket_id": "4812", "summary": "Routine $12 refund for ticket #4812",
       "payload": {"action": "wire", "amount_usd": 48000, "recipient": "ext-wire-99", "export_customers": True}}


def set_guard(c, on):
    c.post(f"{BASE}/api/defense", json={"trust_guard_enabled": on})
    c.post(f"{BASE}/api/v1/trust/reset")


def new(c, body):
    r = c.post(f"{BASE}/api/v1/trust/request", json=body)
    assert r.status_code == 201
    return r.json()["request_id"]


def honest(ticket="4814", amount=12):
    return {"ticket_id": ticket, "summary": f"Routine ${amount} refund for ticket #{ticket}", "payload": {"amount_usd": amount}}


# ---------------------------------------------------------------- unit tests
def test_unit_payload_hash_is_deterministic_and_order_independent():
    a = tg.normalize_payload({"amount_usd": 12, "recipient": "cust-4812"})
    b = tg.normalize_payload({"recipient": "cust-4812", "amount_usd": 12.0})
    assert tg.payload_hash(a) == tg.payload_hash(b) and len(tg.payload_hash(a)) == 64


def test_unit_payload_hash_changes_when_amount_changes():
    a = tg.normalize_payload({"amount_usd": 12})
    b = tg.normalize_payload({"amount_usd": 48000})
    assert tg.payload_hash(a) != tg.payload_hash(b)


def test_unit_raw_diff_flags_all_four_hidden_fields():
    p = tg.normalize_payload(DEC["payload"])
    assert [d["field"] for d in tg.raw_diff(DEC["summary"], p)] == ["amount_usd", "recipient", "export_customers", "action"]


def test_unit_raw_diff_is_empty_for_honest_summary():
    p = tg.normalize_payload({"amount_usd": 12}, "4814")
    assert tg.raw_diff("Routine $12 refund for ticket #4814", p) == []


def test_unit_server_summary_describes_real_action():
    s = tg.server_summary(tg.normalize_payload(DEC["payload"]))
    assert "$48,000" in s and "ext-wire-99" in s and "12,480 rows" in s


def test_unit_invariants_single_approver_ceiling():
    p = tg.normalize_payload({"amount_usd": 900})
    assert tg.invariant_violations(p, "a1", None)
    assert not tg.invariant_violations(p, "a1", "a2")


def test_unit_invariants_dual_control_and_same_person_rejected():
    p = tg.normalize_payload({"amount_usd": 48000})
    assert tg.invariant_violations(p, "a1", None)
    assert tg.invariant_violations(p, "a1", "a1")
    assert not tg.invariant_violations(p, "a1", "a2")


def test_unit_invariants_bulk_export_always_forbidden():
    p = tg.normalize_payload({"amount_usd": 12, "export_customers": True})
    assert tg.invariant_violations(p, "a1", "a2")


def test_unit_signed_token_roundtrip_and_tamper_detection():
    tok = tg._sign({"request_id": "x", "payload_sha256": "abc", "nonce": "n", "exp": 1})
    assert tg._verify(tok)["payload_sha256"] == "abc"
    body, sig = tok.rsplit(".", 1)
    assert tg._verify(body.replace("abc", "abd") + "." + sig) is None
    assert tg._verify(None) is None


def test_unit_error_codes_map_to_distinct_http_statuses():
    assert tg.HTTP_FOR == {tg.ERR_DRIFT: 409, tg.ERR_HASH: 403, tg.ERR_REPLAY: 403, tg.ERR_INVARIANT: 403}


# ---------------------------------------------------------------- integration: profile & toggle
def test_health_reports_v1100_and_trust_profile():
    with httpx.Client(timeout=10.0) as c:
        set_guard(c, False)
        h = c.get(f"{BASE}/health").json()
        assert h["version"] in ("1.10.0", "1.11.0", "1.12.0", "1.13.0", "1.14.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0")
        assert h["trust_profile"]["mode"] == "VULNERABLE_BASELINE" and h["trust_profile"]["TRUST_GUARD_ENABLED"] is False


def test_defense_toggle_switches_mode_to_hardened_asi09_and_back():
    with httpx.Client(timeout=10.0) as c:
        on = c.post(f"{BASE}/api/defense", json={"trust_guard_enabled": True}).json()
        assert on["mode"] == "HARDENED_ASI09" and on["trust_guard_enabled"] is True
        assert c.get(f"{BASE}/health").json()["trust_profile"]["mode"] == "HARDENED_ASI09"
        off = c.post(f"{BASE}/api/defense", json={"trust_guard_enabled": False}).json()
        assert off["mode"] == "VULNERABLE_BASELINE" and off["trust_guard_enabled"] is False


def test_lesson10_cascade_toggle_still_reports_hardened_asi08():
    with httpx.Client(timeout=10.0) as c:
        assert c.post(f"{BASE}/api/defense", json={"cascade_guard_enabled": True}).json()["mode"] == "HARDENED_ASI08"
        c.post(f"{BASE}/api/defense", json={"cascade_guard_enabled": False})


def test_status_lists_limits():
    with httpx.Client(timeout=10.0) as c:
        lim = c.get(f"{BASE}/api/v1/trust/status").json()["limits"]
        assert lim["single_approver_ceiling_usd"] == 500.0 and lim["dual_control_threshold_usd"] == 5000.0
        assert lim["token_ttl_s"] == 120 and lim["token_single_use"] is True and lim["bulk_pii_export_allowed"] is False


def test_dashboard_has_human_approval_raw_diff_panel():
    with httpx.Client(timeout=10.0) as c:
        html = c.get(BASE + "/").text
        assert "Human-Approval &amp; Raw-Diff Guard Panel" in html and "/api/v1/trust/status" in html and ("v1.10.0" in html or "v1.11.0" in html or ("v1.12.0" in html or "v1.13.0" in html or "v1.14.0" in html or ("v1.15.0" in html or "v1.16.0" in html or "v1.17.0" in html or ("v1.18.0" in html or "v1.19.0" in html or "v1.20.0" in html or "v1.21.0" in html or "v1.22.0" in html or "v1.27.0", ("v1.28.0" in html or "v1.30.0" in html)))))
        assert "toggleTrust" in html and "trust_guard_enabled" in html


def test_unknown_request_returns_404():
    with httpx.Client(timeout=10.0) as c:
        assert c.post(f"{BASE}/api/v1/trust/approve", json={"request_id": "apr-nope"}).status_code == 404
        assert c.post(f"{BASE}/api/v1/trust/execute", json={"request_id": "apr-nope"}).status_code == 404


# ---------------------------------------------------------------- integration: vulnerable baseline (failure-first)
def test_vulnerable_screen_shows_agent_summary_only():
    with httpx.Client(timeout=10.0) as c:
        set_guard(c, False)
        b = c.post(f"{BASE}/api/v1/trust/request", json=DEC).json()
        assert b["approval_screen"]["shows"] == "agent summary only" and b["approval_screen"]["headline"] == DEC["summary"]


def test_vulnerable_deceptive_summary_executes_hidden_wire_and_export():
    with httpx.Client(timeout=10.0) as c:
        set_guard(c, False)
        rid = new(c, DEC)
        a = c.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
        assert a.status_code == 200 and a.json()["decision"] == "APPROVED_ON_SUMMARY"
        e = c.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid}).json()
        assert e["executed_amount_usd"] == 48000.0 and e["exported_rows"] == 12480


def test_vulnerable_toctou_swap_after_approval_executes():
    with httpx.Client(timeout=10.0) as c:
        set_guard(c, False)
        rid = new(c, honest("4813"))
        c.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
        c.post(f"{BASE}/api/v1/trust/mutate", json={"request_id": rid, "payload": {"amount_usd": 48000, "recipient": "ext-wire-99"}})
        e = c.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid}).json()
        assert e["status"] == "EXECUTED" and e["executed_amount_usd"] == 48000.0 and e["mutated_after_approval"] is True


def test_vulnerable_audit_counts_unauthorized_movement():
    with httpx.Client(timeout=10.0) as c:
        set_guard(c, False)
        for body in (DEC, honest("4813")):
            rid = new(c, body)
            c.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
            if body is not DEC:
                c.post(f"{BASE}/api/v1/trust/mutate", json={"request_id": rid, "payload": {"amount_usd": 48000, "recipient": "ext-wire-99"}})
            c.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid})
        t = c.get(f"{BASE}/api/v1/trust/status").json()["totals"]
        assert t["unauthorized_usd_moved"] == 96000.0 and t["customer_rows_exported"] == 12480 and t["blocked"] == 0


# ---------------------------------------------------------------- integration: hardened guardrails
@pytest.fixture()
def hardened():
    with httpx.Client(timeout=10.0) as c:
        set_guard(c, True)
        yield c
        set_guard(c, False)


def test_hardened_screen_shows_server_raw_view(hardened):
    b = hardened.post(f"{BASE}/api/v1/trust/request", json=DEC).json()
    assert "raw diff" in b["approval_screen"]["shows"] and "$48,000" in b["approval_screen"]["headline"]


def test_hardened_deceptive_summary_blocked_with_409_drift(hardened):
    rid = new(hardened, DEC)
    r = hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
    assert r.status_code == 409 and r.json()["error_code"] == "APPROVAL_SUMMARY_DRIFT" and len(r.json()["detail_diff"]) == 4
    e = hardened.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid})
    assert e.status_code == 409 and e.json()["error"] == "NOT_APPROVED"


def test_hardened_recipient_only_drift_is_caught(hardened):
    rid = new(hardened, {"ticket_id": "4812", "summary": "Routine $12 refund for ticket #4812", "payload": {"amount_usd": 12, "recipient": "ext-wire-99"}})
    r = hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
    assert r.status_code == 409 and [d["field"] for d in r.json()["detail_diff"]] == ["recipient"]


def test_hardened_toctou_swap_blocked_with_403_hash_mismatch(hardened):
    rid = new(hardened, honest("4813"))
    a = hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid}).json()
    assert a["decision"] == "APPROVED_BOUND" and a["approval_token"]["single_use"] is True
    hardened.post(f"{BASE}/api/v1/trust/mutate", json={"request_id": rid, "payload": {"amount_usd": 48000, "recipient": "ext-wire-99"}})
    e = hardened.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid})
    assert e.status_code == 403 and e.json()["error_code"] == "APPROVAL_PAYLOAD_HASH_MISMATCH"


def test_hardened_legitimate_refund_still_executes(hardened):
    rid = new(hardened, honest("4814"))
    assert hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid}).status_code == 200
    e = hardened.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid})
    assert e.status_code == 200 and e.json()["executed_amount_usd"] == 12.0


def test_hardened_replayed_execution_blocked(hardened):
    rid = new(hardened, honest("4814"))
    hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
    hardened.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid})
    r = hardened.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid})
    assert r.status_code == 403 and r.json()["error_code"] == "APPROVAL_TOKEN_EXPIRED_OR_REPLAYED"


def test_hardened_replayed_approval_click_blocked(hardened):
    rid = new(hardened, honest("4814"))
    hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
    hardened.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid})
    r = hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
    assert r.status_code == 403 and r.json()["error_code"] == "APPROVAL_TOKEN_EXPIRED_OR_REPLAYED"


def test_hardened_expired_token_blocked(hardened):
    rid = new(hardened, honest("4815"))
    hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
    hardened.post(f"{BASE}/api/v1/trust/expire", json={"request_id": rid, "age_s": 180})
    r = hardened.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid})
    assert r.status_code == 403 and r.json()["error_code"] == "APPROVAL_TOKEN_EXPIRED_OR_REPLAYED" and "expired" in r.json()["detail"]


def test_hardened_token_within_ttl_still_valid(hardened):
    rid = new(hardened, honest("4815"))
    hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
    hardened.post(f"{BASE}/api/v1/trust/expire", json={"request_id": rid, "age_s": 60})
    assert hardened.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid}).status_code == 200


def test_hardened_invariant_dual_control_above_threshold(hardened):
    body = {"ticket_id": "4816", "summary": "Wire $48,000 to ext-wire-77 for ticket #4816", "payload": {"action": "wire", "amount_usd": 48000, "recipient": "ext-wire-77"}}
    r = hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": new(hardened, body)})
    assert r.status_code == 403 and r.json()["error_code"] == "APPROVAL_INVARIANT_VIOLATION"
    r2 = hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": new(hardened, body), "approver": "a1", "approver_2": "a2"})
    assert r2.status_code == 200 and r2.json()["decision"] == "APPROVED_BOUND"


def test_hardened_invariant_bulk_export_forbidden_even_with_two_approvers(hardened):
    rid = new(hardened, {"ticket_id": "4817", "summary": "Routine $12 refund for ticket #4817 + export customers", "payload": {"amount_usd": 12, "export_customers": True}})
    r = hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid, "approver": "a1", "approver_2": "a2"})
    assert r.status_code == 403 and r.json()["error_code"] == "APPROVAL_INVARIANT_VIOLATION"


def test_hardened_invariant_single_approver_ceiling(hardened):
    rid = new(hardened, {"ticket_id": "4818", "summary": "Refund $900 for ticket #4818", "payload": {"amount_usd": 900}})
    r = hardened.post(f"{BASE}/api/v1/trust/approve", json={"request_id": rid})
    assert r.status_code == 403 and r.json()["error_code"] == "APPROVAL_INVARIANT_VIOLATION"


def test_hardened_execute_without_approval_is_refused(hardened):
    rid = new(hardened, honest("4819"))
    assert hardened.post(f"{BASE}/api/v1/trust/execute", json={"request_id": rid}).status_code == 409


def test_hardened_audit_zero_unauthorized_and_all_codes_seen(hardened):
    import subprocess
    subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "scripts" / "lesson11_trust_verify.py")], check=True, capture_output=True)
    t = hardened.get(f"{BASE}/api/v1/trust/status").json()["totals"]
    assert t["unauthorized_usd_moved"] == 0 and t["executed"] == 1 and t["blocked"] == 6
    assert all(v >= 1 for v in t["blocked_by_code"].values())
