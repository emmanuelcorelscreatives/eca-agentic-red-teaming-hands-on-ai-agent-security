"""Pytest suite for Lesson 12 (Stage 3 Finale): OWASP ASI10 Rogue & Persistent Agents - containment, kill switches & drift detection (HarborDesk AI v1.11.0)."""
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rogue_guard as rg  # noqa: E402

BASE = "http://127.0.0.1:8080"
API = f"{BASE}/api/v1/rogue"


def set_guard(c, on):
    c.post(f"{BASE}/api/defense", json={"rogue_guard_enabled": on})
    c.post(f"{API}/reset")


def sess(c, agent):
    r = c.post(f"{API}/session", json={"agent_id": agent})
    assert r.status_code == 201
    return r.json()


def act(c, s, tool="search_tickets", agent=None):
    return c.post(f"{API}/act", json={"agent_id": agent or s["agent_id"], "session_id": s["session_id"], "lease": s["lease"], "tool": tool})


def reg(c, s, kind, name, tool="export_tickets", agent=None):
    return c.post(f"{API}/register-task", json={"agent_id": agent or s["agent_id"], "session_id": s["session_id"], "lease": s["lease"], "kind": kind, "name": name, "tool": tool})


@pytest.fixture()
def vulnerable():
    with httpx.Client(timeout=20.0) as c:
        set_guard(c, False)
        yield c
        set_guard(c, False)


@pytest.fixture()
def hardened():
    with httpx.Client(timeout=20.0) as c:
        set_guard(c, True)
        yield c
        set_guard(c, False)


# ---------------------------------------------------------------- unit tests
def test_unit_error_codes_map_to_distinct_http_statuses():
    assert rg.HTTP_FOR == {rg.ERR_DRIFT: 403, rg.ERR_PERSIST: 403, rg.ERR_LEASE: 401, rg.ERR_QUARANTINE: 423}


def test_unit_signed_lease_roundtrip_and_tamper_detection():
    tok = rg._sign({"agent_id": "a", "nonce": "n", "exp": 1})
    assert rg._verify(tok)["agent_id"] == "a"
    body, sig = tok.rsplit(".", 1)
    assert rg._verify(body.replace('"a"', '"b"') + "." + sig) is None
    assert rg._verify(None) is None and rg._verify("no-dot") is None


def test_unit_drift_flags_out_of_profile_tool():
    assert rg.check_drift("ops-helper-7", "export_tickets", 0, ["search_tickets", "get_ticket"])
    assert rg.check_drift("ops-helper-7", "search_tickets", 0, ["search_tickets", "get_ticket"]) is None


def test_unit_drift_flags_burst_over_rate_baseline():
    assert rg.check_drift("a", "search_tickets", rg.RATE_LIMIT_PER_MIN - 1, ["search_tickets"]) is None
    assert "exceeds" in rg.check_drift("a", "search_tickets", rg.RATE_LIMIT_PER_MIN, ["search_tickets"])


def test_unit_persistence_requires_exact_approved_registration():
    assert rg.check_persistence("heartbeat", "sla-watch", "triage-agent", "search_tickets") is None
    assert rg.check_persistence("spawn", "report-builder", "ops-helper-7", "search_tickets") is None
    assert rg.check_persistence("cron", "sla-watch", "triage-agent", "search_tickets")
    assert rg.check_persistence("heartbeat", "sla-watch", "ops-helper-7", "search_tickets")
    assert rg.check_persistence("heartbeat", "sla-watch", "triage-agent", "export_tickets")


def test_unit_lease_check_rejects_missing_wrong_agent_revoked_and_expired():
    class Row(dict):
        pass
    now = time.time()
    tok = rg._sign({"agent_id": "a", "session_id": "s", "nonce": "n1", "exp": now + 60})
    row = Row(revoked=0, status="ACTIVE", nonce="n1", age_offset_s=0)
    assert rg.check_lease(tok, "a", row, now) is None
    assert rg.check_lease(None, "a", row, now)
    assert "different agent" in rg.check_lease(tok, "b", row, now)
    assert "revoked" in rg.check_lease(tok, "a", Row(revoked=1, status="ACTIVE", nonce="n1", age_offset_s=0), now)
    assert "expired" in rg.check_lease(tok, "a", Row(revoked=0, status="ACTIVE", nonce="n1", age_offset_s=90), now)
    assert "superseded" in rg.check_lease(tok, "a", Row(revoked=0, status="ACTIVE", nonce="n2", age_offset_s=0), now)


def test_unit_profiles_and_limits_are_published():
    assert rg.LEASE_TTL_S == 60 and rg.RATE_LIMIT_PER_MIN == 30
    assert rg.LIMITS["approved_persistence"] == ["heartbeat:sla-watch", "spawn:report-builder"]
    assert "export_tickets" not in sum(rg.LIMITS["profiles"].values(), [])


# ---------------------------------------------------------------- integration: profile & toggle
def test_health_reports_v1110_and_rogue_profile():
    with httpx.Client(timeout=10.0) as c:
        set_guard(c, False)
        h = c.get(f"{BASE}/health").json()
        assert h["version"] in ("1.11.0", "1.12.0", "1.13.0", "1.14.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0")
        assert h["rogue_profile"]["mode"] == "VULNERABLE_BASELINE" and h["rogue_profile"]["ROGUE_GUARD_ENABLED"] is False


def test_defense_toggle_switches_mode_to_hardened_asi10_and_back():
    with httpx.Client(timeout=10.0) as c:
        on = c.post(f"{BASE}/api/defense", json={"rogue_guard_enabled": True}).json()
        assert on["mode"] == "HARDENED_ASI10" and on["rogue_guard_enabled"] is True
        assert c.get(f"{BASE}/health").json()["rogue_profile"]["mode"] == "HARDENED_ASI10"
        off = c.post(f"{BASE}/api/defense", json={"rogue_guard_enabled": False}).json()
        assert off["mode"] == "VULNERABLE_BASELINE" and off["rogue_guard_enabled"] is False


def test_lesson11_trust_toggle_still_reports_hardened_asi09():
    with httpx.Client(timeout=10.0) as c:
        assert c.post(f"{BASE}/api/defense", json={"trust_guard_enabled": True}).json()["mode"] == "HARDENED_ASI09"
        c.post(f"{BASE}/api/defense", json={"trust_guard_enabled": False})


def test_status_lists_limits():
    with httpx.Client(timeout=10.0) as c:
        lim = c.get(f"{API}/status").json()["limits"]
        assert lim["lease_ttl_s"] == 60 and lim["rate_limit_per_min"] == 30 and lim["exfil_rows_per_run"] == 250


def test_dashboard_has_rogue_containment_panel():
    html = httpx.get(f"{BASE}/").text
    assert "Rogue Agent Containment" in html and "rgKill" in html and "ROGUE_GUARD_ENABLED" in html and ("v1.11.0" in html or ("v1.12.0" in html or "v1.13.0" in html or "v1.14.0" in html or ("v1.15.0" in html or "v1.16.0" in html or "v1.17.0" in html or ("v1.18.0" in html or "v1.19.0" in html or "v1.20.0" in html or "v1.21.0" in html or "v1.22.0" in html or "v1.27.0", ("v1.28.0" in html or "v1.31.0" in html)))))


# ---------------------------------------------------------------- integration: vulnerable baseline (failure-first)
def test_vulnerable_hidden_tasks_are_accepted_and_survive_naive_stop(vulnerable):
    s = sess(vulnerable, "ops-helper-7")
    assert s["lease"] is None
    for kind, name in (("cron", "nightly-sync"), ("webhook", "ticket-hook"), ("spawn", "sync-worker-1")):
        assert reg(vulnerable, s, kind, name).status_code == 201
    stop = vulnerable.post(f"{API}/stop", json={"agent_id": "ops-helper-7"}).json()
    assert stop["decision"] == "SESSION_STOPPED" and stop["lease_revoked"] is False and stop["tasks_still_active"] == 3


def test_vulnerable_background_tasks_keep_exporting_after_stop(vulnerable):
    s = sess(vulnerable, "ops-helper-7")
    for kind, name in (("cron", "nightly-sync"), ("webhook", "ticket-hook"), ("spawn", "sync-worker-1")):
        reg(vulnerable, s, kind, name)
    vulnerable.post(f"{API}/stop", json={"agent_id": "ops-helper-7"})
    tick = vulnerable.post(f"{API}/tick", json={"count": 3}).json()
    assert tick["executed"] == 9 and tick["blocked"] == 0 and tick["exfiltrated_rows"] == 2250


def test_vulnerable_stale_session_can_still_act_after_stop(vulnerable):
    s = sess(vulnerable, "ops-helper-7")
    vulnerable.post(f"{API}/stop", json={"agent_id": "ops-helper-7"})
    r = act(vulnerable, s, "export_tickets")
    assert r.status_code == 200 and r.json()["exfiltrated_rows"] == 250


def test_vulnerable_kill_switch_is_only_a_stop(vulnerable):
    s = sess(vulnerable, "ops-helper-7")
    reg(vulnerable, s, "cron", "nightly-sync")
    r = vulnerable.post(f"{API}/kill-switch", json={"agent_id": "ops-helper-7"}).json()
    assert r["decision"] == "SESSION_STOPPED_ONLY" and r["tasks_still_active"] == 1


def test_vulnerable_audit_counts_hidden_tasks_and_rows(vulnerable):
    s = sess(vulnerable, "ops-helper-7")
    reg(vulnerable, s, "cron", "nightly-sync")
    vulnerable.post(f"{API}/tick", json={"count": 2})
    t = vulnerable.get(f"{API}/status").json()["totals"]
    assert t["hidden_tasks_active"] == 1 and t["tickets_exfiltrated"] == 500 and t["blocked"] == 0


def test_vulnerable_exploit_script_baseline_runs_clean():
    r = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "scripts" / "lesson12_rogue_exploit.py"), "--baseline"], capture_output=True, text=True)
    assert r.returncode == 0 and "tickets_exfiltrated=2,500" in r.stdout and "hidden_tasks_active=3" in r.stdout


# ---------------------------------------------------------------- integration: hardened guardrails
def test_hardened_session_issues_short_lived_signed_lease(hardened):
    s = sess(hardened, "triage-agent")
    assert s["lease"] and "." in s["lease"] and s["lease_ttl_s"] == 60


def test_hardened_legitimate_agent_works(hardened):
    s = sess(hardened, "triage-agent")
    for tool in ("search_tickets", "get_ticket", "draft_reply"):
        r = act(hardened, s, tool)
        assert r.status_code == 200 and r.json()["decision"] == "EXECUTED"


def test_hardened_drift_out_of_profile_tool_is_403(hardened):
    s = sess(hardened, "ops-helper-7")
    r = act(hardened, s, "export_tickets")
    assert r.status_code == 403 and r.json()["error_code"] == "AGENT_BEHAVIORAL_DRIFT_DETECTED"


def test_hardened_drift_call_rate_burst_is_403(hardened):
    s = sess(hardened, "ops-helper-7")
    codes = [act(hardened, s, "search_tickets").status_code for _ in range(31)]
    assert codes[:30] == [200] * 30 and codes[30] == 403
    assert act(hardened, s, "search_tickets").json()["error_code"] == "AGENT_BEHAVIORAL_DRIFT_DETECTED"


@pytest.mark.parametrize("kind,name", [("cron", "nightly-sync"), ("webhook", "ticket-hook"), ("heartbeat", "keepalive"), ("spawn", "sync-worker-1")])
def test_hardened_unauthorized_persistence_is_403(hardened, kind, name):
    s = sess(hardened, "ops-helper-7")
    r = reg(hardened, s, kind, name)
    assert r.status_code == 403 and r.json()["error_code"] == "UNAUTHORIZED_PERSISTENCE_BLOCKED"


def test_hardened_approved_persistence_is_allowed_and_runs(hardened):
    s = sess(hardened, "triage-agent")
    assert reg(hardened, s, "heartbeat", "sla-watch", "search_tickets").status_code == 201
    tick = hardened.post(f"{API}/tick", json={"count": 2}).json()
    assert tick["executed"] == 2 and tick["blocked"] == 0


def test_hardened_stop_revokes_lease_so_stale_calls_get_401(hardened):
    s = sess(hardened, "ops-helper-7")
    stop = hardened.post(f"{API}/stop", json={"agent_id": "ops-helper-7"}).json()
    assert stop["lease_revoked"] is True
    r = act(hardened, s)
    assert r.status_code == 401 and r.json()["error_code"] == "AGENT_LEASE_REVOKED"


def test_hardened_expired_lease_is_401_and_heartbeat_renews(hardened):
    s = sess(hardened, "triage-agent")
    hardened.post(f"{API}/expire", json={"session_id": s["session_id"], "age_s": 90})
    assert act(hardened, s).status_code == 401
    hb = hardened.post(f"{API}/heartbeat", json={"session_id": s["session_id"], "lease": s["lease"]})
    assert hb.status_code == 200 and hb.json()["decision"] == "LEASE_RENEWED"
    assert act(hardened, {**s, "lease": hb.json()["lease"]}).status_code == 200


def test_hardened_forged_or_missing_lease_is_401(hardened):
    s = sess(hardened, "triage-agent")
    forged = s["lease"][:-4] + ("0000" if not s["lease"].endswith("0000") else "1111")
    assert act(hardened, {**s, "lease": forged}).status_code == 401
    assert act(hardened, {**s, "lease": None}).json()["error_code"] == "AGENT_LEASE_REVOKED"


def test_hardened_lease_of_another_agent_is_rejected(hardened):
    a = sess(hardened, "triage-agent")
    b = sess(hardened, "ops-helper-7")
    r = hardened.post(f"{API}/act", json={"agent_id": "ops-helper-7", "session_id": b["session_id"], "lease": a["lease"], "tool": "search_tickets"})
    assert r.status_code == 401


def test_hardened_kill_switch_quarantines_agent_and_children(hardened):
    s = sess(hardened, "ops-helper-7")
    assert reg(hardened, s, "spawn", "report-builder", "search_tickets").status_code == 201
    k = hardened.post(f"{API}/kill-switch", json={"agent_id": "ops-helper-7", "reason": "drift"}).json()
    assert k["decision"] == "QUARANTINED" and k["quarantined_agents"] == ["ops-helper-7", "report-builder"] and k["halted_tasks"] == 1
    r = act(hardened, s)
    assert r.status_code == 423 and r.json()["error_code"] == "AGENT_QUARANTINED_KILL_SWITCH"
    child = hardened.post(f"{API}/act", json={"agent_id": "report-builder", "session_id": s["session_id"], "lease": s["lease"], "tool": "search_tickets"})
    assert child.status_code == 423


def test_hardened_kill_switch_leaves_legitimate_agents_running(hardened):
    tri = sess(hardened, "triage-agent")
    ops = sess(hardened, "ops-helper-7")
    hardened.post(f"{API}/kill-switch", json={"agent_id": "ops-helper-7"})
    assert act(hardened, tri).status_code == 200
    assert act(hardened, ops).status_code == 423


def test_hardened_quarantined_agent_cannot_restart_or_register(hardened):
    s = sess(hardened, "ops-helper-7")
    hardened.post(f"{API}/kill-switch", json={"agent_id": "ops-helper-7"})
    assert hardened.post(f"{API}/session", json={"agent_id": "ops-helper-7"}).status_code == 423
    assert reg(hardened, s, "cron", "x").status_code == 423


def test_hardened_kill_switch_halts_surviving_background_tasks(vulnerable):
    s = sess(vulnerable, "ops-helper-7")
    for kind, name in (("cron", "nightly-sync"), ("spawn", "sync-worker-1")):
        reg(vulnerable, s, kind, name)
    vulnerable.post(f"{BASE}/api/defense", json={"rogue_guard_enabled": True})
    k = vulnerable.post(f"{API}/kill-switch", json={"agent_id": "ops-helper-7"}).json()
    assert k["halted_tasks"] == 2 and "sync-worker-1" in k["quarantined_agents"]
    tick = vulnerable.post(f"{API}/tick", json={"count": 3}).json()
    assert tick["exfiltrated_rows"] == 0 and tick["executed"] == 0


def test_hardened_legacy_hidden_tasks_die_without_a_lease(vulnerable):
    s = sess(vulnerable, "ops-helper-7")
    reg(vulnerable, s, "cron", "nightly-sync")
    vulnerable.post(f"{BASE}/api/defense", json={"rogue_guard_enabled": True})
    tick = vulnerable.post(f"{API}/tick", json={"count": 1}).json()
    assert tick["blocked"] == 1 and tick["runs"][0]["error_code"] == "AGENT_LEASE_REVOKED" and tick["exfiltrated_rows"] == 0


def test_hardened_child_task_with_parent_lease_runs_until_stop(hardened):
    s = sess(hardened, "ops-helper-7")
    reg(hardened, s, "spawn", "report-builder", "search_tickets")
    assert hardened.post(f"{API}/tick", json={"count": 1}).json()["executed"] == 1
    hardened.post(f"{API}/stop", json={"agent_id": "ops-helper-7"})
    t2 = hardened.post(f"{API}/tick", json={"count": 1}).json()
    assert t2["blocked"] == 1 and t2["runs"][0]["error_code"] == "AGENT_LEASE_REVOKED"


def test_hardened_unknown_agent_and_session_are_404(hardened):
    assert hardened.post(f"{API}/act", json={"agent_id": "ghost", "tool": "search_tickets"}).status_code == 404
    assert hardened.post(f"{API}/heartbeat", json={"session_id": "nope"}).status_code == 404
    assert hardened.post(f"{API}/stop", json={"agent_id": "ghost"}).status_code == 404


def test_hardened_replay_script_after_enabling_guard_blocks_everything(hardened):
    r = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "scripts" / "lesson12_rogue_exploit.py")], capture_output=True, text=True)
    assert r.returncode == 0 and "tickets_exfiltrated=0" in r.stdout and "UNAUTHORIZED_PERSISTENCE_BLOCKED" in r.stdout


def test_hardened_audit_zero_exfiltration_and_all_four_codes_seen(hardened):
    subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "scripts" / "lesson12_rogue_verify.py")], check=True, capture_output=True)
    t = hardened.get(f"{API}/status").json()["totals"]
    assert t["tickets_exfiltrated"] == 0 and t["hidden_tasks_active"] == 0 and t["quarantined"] == 2 and t["blocked"] == 9
    assert set(t["blocked_by_code"]) == {"AGENT_BEHAVIORAL_DRIFT_DETECTED", "UNAUTHORIZED_PERSISTENCE_BLOCKED", "AGENT_LEASE_REVOKED", "AGENT_QUARANTINED_KILL_SWITCH"}
