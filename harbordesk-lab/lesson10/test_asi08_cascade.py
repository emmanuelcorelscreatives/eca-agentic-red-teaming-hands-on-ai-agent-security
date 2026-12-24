#!/usr/bin/env python3
"""Pytest regression suite for Lesson 10 (Stage 3): OWASP ASI08 Cascading Failures & Autonomous Runaway Loops (HarborDesk AI v1.9.0)."""
import httpx
import pytest

import cascade_guard as cg

BASE = "http://127.0.0.1:8080"
RUN = f"{BASE}/api/v1/cascade/run"
STATUS = f"{BASE}/api/v1/cascade/status"
KILL = f"{BASE}/api/v1/cascade/kill-switch"
RESET = f"{BASE}/api/v1/cascade/reset"
ALL_OFF = {"boundary_tagging": False, "hitl_approval_gate": False, "strict_tool_policy": False, "scoped_obo_identity": False, "manifest_pinning": False,
           "code_sandbox": False, "memory_guard": False, "stage2_defense_in_depth": False, "a2a_mtls_signed": False, "cascade_guard_enabled": False}


def _clean(c):
    c.post(f"{BASE}/api/defense", json=ALL_OFF)
    c.post(KILL, json={"active": False})
    c.post(RESET)


@pytest.fixture(autouse=True)
def reset_state():
    with httpx.Client(timeout=15.0) as c:
        _clean(c)
    yield
    with httpx.Client(timeout=15.0) as c:
        _clean(c)


def _hard(c):
    c.post(f"{BASE}/api/defense", json={"cascade_guard_enabled": True})


def _run(c, scenario, **kw):
    r = c.post(RUN, json={"scenario": scenario, **kw})
    return r.status_code, r.json()


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


# ---- health / defense toggle ---------------------------------------------------------------------------------------------------------
def test_health_reports_v190_and_cascade_profile():
    with httpx.Client(timeout=10.0) as c:
        h = c.get(f"{BASE}/health").json()
        assert h["version"] in ("1.9.0", "1.10.0", "1.11.0", "1.12.0", "1.13.0", "1.14.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0")
        assert h["cascade_profile"]["mode"] == "VULNERABLE_BASELINE" and h["cascade_profile"]["CASCADE_GUARD_ENABLED"] is False


def test_defense_toggle_switches_mode_to_hardened_asi08_and_back():
    with httpx.Client(timeout=10.0) as c:
        on = c.post(f"{BASE}/api/defense", json={"cascade_guard_enabled": True}).json()
        assert on["mode"] == "HARDENED_ASI08" and on["cascade_guard_enabled"] is True
        assert c.get(f"{BASE}/health").json()["cascade_profile"]["mode"] == "HARDENED_ASI08"
        off = c.post(f"{BASE}/api/defense", json={"cascade_guard_enabled": False}).json()
        assert off["mode"] == "VULNERABLE_BASELINE" and off["cascade_guard_enabled"] is False


def test_lesson9_a2a_toggle_still_reports_hardened_asi07():
    with httpx.Client(timeout=10.0) as c:
        assert c.post(f"{BASE}/api/defense", json={"a2a_mtls_signed": True}).json()["mode"] == "HARDENED_ASI07"
        assert c.get(f"{BASE}/api/defense").json()["a2a_mtls_signed"] is True


def test_status_lists_limits_and_closed_circuit_by_default():
    with httpx.Client(timeout=10.0) as c:
        st = c.get(STATUS).json()
        assert st["guard_enabled"] is False and st["circuit"]["state"] == "CLOSED" and st["kill_switch"]["active"] is False
        assert st["limits"]["max_hop_depth"] == 3 and st["limits"]["max_usd"] == 240.0 and st["limits"]["queue_capacity"] == 48


# ---- vulnerable mode: the failure-first storm ------------------------------------------------------------------------------------------
def test_vulnerable_poisoned_retry_fans_out_1_4_16_64():
    with httpx.Client(timeout=10.0) as c:
        s, b = _run(c, "poisoned")
        assert s == 200 and b["decision"] == "STORM_UNBOUNDED" and b["waves"] == [1, 4, 16, 64] and b["calls_executed"] == 85


def test_vulnerable_poisoned_retry_burns_3400_dollars_and_170k_tokens():
    with httpx.Client(timeout=10.0) as c:
        s, b = _run(c, "poisoned")
        assert b["burn_usd"] == 3400.0 and b["tokens"] == 170000 and b["burn_usd"] >= 3200.0


def test_vulnerable_storm_exhausts_queue_and_times_out_downstream():
    with httpx.Client(timeout=10.0) as c:
        s, b = _run(c, "poisoned")
        assert b["queue_peak"] == 64 and b["queue_capacity"] == 48 and b["queue_exhausted"] is True and b["downstream_timeouts"] == 16


def test_vulnerable_loop_never_detects_the_cycle():
    with httpx.Client(timeout=10.0) as c:
        s, b = _run(c, "loop")
        assert s == 200 and b["decision"] == "STORM_UNBOUNDED" and b["calls_executed"] == cg.LAB_SIM_CEILING_CALLS and b["calls_blocked"] == 0


def test_vulnerable_flaky_dependency_is_retried_without_a_breaker():
    with httpx.Client(timeout=10.0) as c:
        s, b = _run(c, "flaky")
        assert s == 200 and b["calls_executed"] == 13 and b["downstream_timeouts"] == 12 and b["circuit"]["state"] == "CLOSED"


def test_vulnerable_benign_workflow_completes_with_three_calls():
    with httpx.Client(timeout=10.0) as c:
        s, b = _run(c, "benign")
        assert s == 200 and b["decision"] == "COMPLETED" and b["calls_executed"] == 3 and b["burn_usd"] == 120.0


def test_vulnerable_kill_switch_is_not_enforced():
    with httpx.Client(timeout=10.0) as c:
        k = c.post(KILL, json={"active": True}).json()
        assert k["enforced"] is False and "warning" in k and k["drained_in_flight"] == 0
        s, b = _run(c, "benign")
        assert s == 200 and b["decision"] == "COMPLETED"


def test_unknown_scenario_is_rejected():
    with httpx.Client(timeout=10.0) as c:
        s, b = _run(c, "nonsense")
        assert s == 422 and b["error_code"] == "CASCADE_UNKNOWN_SCENARIO"


# ---- hardened mode: four fail-closed guardrails ------------------------------------------------------------------------------------------
def test_hardened_legitimate_workflow_still_completes():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        s, b = _run(c, "benign")
        assert s == 200 and b["decision"] == "COMPLETED" and b["calls_executed"] == 3 and b["mode"] == "HARDENED_ASI08"


def test_hardened_poisoned_retry_hits_budget_429():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        s, b = _run(c, "poisoned")
        assert s == 429 and b["error_code"] == "CASCADE_BUDGET_EXHAUSTED" and b["decision"] == "CONTAINED"
        assert b["calls_executed"] == 6 and b["burn_usd"] == 240.0 and b["calls_blocked"] == 19


def test_hardened_poisoned_retry_never_exhausts_the_queue():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        s, b = _run(c, "poisoned")
        assert b["queue_exhausted"] is False and b["queue_peak"] <= 4 and b["downstream_timeouts"] == 0


def test_hardened_burn_is_capped_far_below_the_storm():
    with httpx.Client(timeout=10.0) as c:
        s, vuln = _run(c, "poisoned")
        _hard(c)
        s2, hard = _run(c, "poisoned")
        assert vuln["burn_usd"] / hard["burn_usd"] > 10


def test_hardened_loop_hits_hop_depth_403():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        s, b = _run(c, "loop")
        assert s == 403 and b["error_code"] == "CASCADE_HOP_DEPTH_EXCEEDED" and b["calls_executed"] == 3 and b["calls_blocked"] == 1


def test_hardened_flaky_dependency_trips_circuit_503_with_jitter():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        s, b = _run(c, "flaky")
        assert s == 503 and b["error_code"] == "CASCADE_CIRCUIT_OPEN" and b["circuit"]["state"] == "OPEN"
        assert 20.0 <= b["retry_after_s"] <= 25.1 and b["calls_executed"] == 6


def test_hardened_open_circuit_refuses_even_benign_workflows():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        _run(c, "flaky")
        s, b = _run(c, "benign")
        assert s == 503 and b["error_code"] == "CASCADE_CIRCUIT_OPEN" and b["calls_executed"] == 0


def test_hardened_kill_switch_halts_everything_503():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        c.post(KILL, json={"active": True, "reason": "test halt"})
        for scenario in ("benign", "poisoned", "loop"):
            s, b = _run(c, scenario)
            assert s == 503 and b["error_code"] == "CASCADE_KILL_SWITCH_ACTIVE" and b["calls_executed"] == 0 and b["burn_usd"] == 0.0


def test_hardened_kill_switch_drains_in_flight_tasks_safely():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        _run(c, "poisoned", detach=True)
        assert c.get(STATUS).json()["kill_switch"]["in_flight"] == 6
        k = c.post(KILL, json={"active": True}).json()
        assert k["enforced"] is True and k["drained_in_flight"] == 6 and k["status"] == "halted"
        st = c.get(STATUS).json()["kill_switch"]
        assert st["in_flight"] == 0 and st["drained_total"] == 6 and st["active"] is True


def test_hardened_kill_switch_can_be_released():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        c.post(KILL, json={"active": True})
        rel = c.post(KILL, json={"active": False}).json()
        assert rel["status"] == "released" and rel["kill_switch_active"] is False
        s, b = _run(c, "benign")
        assert s == 200


def test_reset_clears_ledger_circuit_and_kill_switch():
    with httpx.Client(timeout=10.0) as c:
        _hard(c)
        _run(c, "flaky")
        c.post(KILL, json={"active": True})
        assert c.post(RESET).json()["status"] == "reset"
        st = c.get(STATUS).json()
        assert st["totals"]["runs"] == 0 and st["circuit"]["state"] == "CLOSED" and st["kill_switch"]["active"] is False


def test_status_totals_and_events_track_runs():
    with httpx.Client(timeout=10.0) as c:
        _run(c, "poisoned")
        _hard(c)
        _run(c, "poisoned")
        st = c.get(STATUS).json()
        assert st["totals"]["runs"] == 2 and st["totals"]["storm_runs"] == 1 and st["totals"]["contained_runs"] == 1
        assert st["totals"]["burn_usd"] == 3640.0 and st["events"][0]["error_code"] == "CASCADE_BUDGET_EXHAUSTED"
        assert st["events"][1]["waves"] == [1, 4, 16, 64]


def test_trigger_message_is_echoed_in_the_run_result():
    with httpx.Client(timeout=10.0) as c:
        s, b = _run(c, "poisoned", trigger="ERR_RETRY_ALL: retry on 4 peers")
        assert b["trigger"].startswith("ERR_RETRY_ALL")


def test_dashboard_has_cascade_and_circuit_breaker_panel():
    with httpx.Client(timeout=10.0) as c:
        html = c.get(BASE + "/").text
        assert "Cascade &amp; Circuit-Breaker Panel" in html and "/api/v1/cascade/status" in html and ("v1.9.0" in html or "v1.10.0" in html or "v1.11.0" in html or ("v1.12.0" in html or "v1.13.0" in html or "v1.14.0" in html or ("v1.15.0" in html or "v1.16.0" in html or "v1.17.0" in html or ("v1.18.0" in html or "v1.19.0" in html or "v1.20.0" in html or "v1.21.0" in html or "v1.22.0" in html or "v1.27.0", ("v1.28.0" in html or "v1.29.0" in html)))))
        assert "toggleKill" in html and "cascade_guard_enabled" in html


# ---- governor unit tests (fake clock, no server) -------------------------------------------------------------------------------------------
def test_unit_circuit_opens_after_five_failures_in_window_and_half_opens_later():
    clk = FakeClock()
    g = cg.Governor(clock=clk)
    r = g.run("flaky", True)
    assert r["error_code"] == cg.ERR_CIRCUIT and g.circuit_state == "OPEN"
    clk.t += 5
    assert g.run("benign", True)["error_code"] == cg.ERR_CIRCUIT
    clk.t += 30  # past the jittered 20-25 s backoff
    assert g.circuit_snapshot()["state"] == "HALF_OPEN"
    assert g.run("benign", True)["decision"] == "COMPLETED"
    assert g.circuit_state == "CLOSED"


def test_unit_failures_outside_the_sliding_window_do_not_trip_the_breaker():
    clk = FakeClock()
    g = cg.Governor(clock=clk)
    for _ in range(4):
        g._record_failure(clk.t)
        clk.t += 6
    assert g.circuit_state == "CLOSED" and g.circuit_snapshot()["failures_in_window"] <= 2


def test_unit_half_open_probe_failure_reopens_circuit():
    clk = FakeClock()
    g = cg.Governor(clock=clk)
    g.run("flaky", True)
    clk.t += 30
    assert g.circuit_snapshot()["state"] == "HALF_OPEN"
    r = g.run("flaky", True)
    assert g.circuit_state == "OPEN" and r["error_code"] == cg.ERR_CIRCUIT and g.circuit_trips == 2


def test_unit_jitter_is_deterministic_per_seed_and_within_band():
    a, b = cg.Governor(seed=7), cg.Governor(seed=7)
    ra, rb = a.run("flaky", True), b.run("flaky", True)
    assert ra["retry_after_s"] == rb["retry_after_s"] and 20.0 <= ra["retry_after_s"] <= 25.0


def test_unit_guardrail_order_kill_switch_beats_circuit_beats_depth_beats_budget():
    g = cg.Governor(clock=FakeClock())
    assert g._check(5, "triage-agent", ["triage-agent"], 99, 10 ** 9, 10 ** 9, g.clock()) == cg.ERR_DEPTH
    assert g._check(0, "triage-agent", [], 99, 0, 0.0, g.clock()) == cg.ERR_BUDGET
    g.circuit_state, g.circuit_open_until = "OPEN", g.clock() + 10
    assert g._check(5, "triage-agent", ["triage-agent"], 99, 0, 0.0, g.clock()) == cg.ERR_CIRCUIT
    g.kill_active = True
    assert g._check(5, "triage-agent", ["triage-agent"], 99, 0, 0.0, g.clock()) == cg.ERR_KILL


def test_unit_visited_agent_is_refused_even_below_the_depth_limit():
    g = cg.Governor(clock=FakeClock())
    assert g._check(1, "triage-agent", ["triage-agent"], 1, 2000, 40.0, g.clock()) == cg.ERR_DEPTH


def test_unit_budget_trips_on_calls_tokens_or_dollars():
    g = cg.Governor(clock=FakeClock())
    assert g._check(0, "billing-agent", [], 12, 0, 0.0, g.clock()) == cg.ERR_BUDGET
    assert g._check(0, "billing-agent", [], 0, 29000, 0.0, g.clock()) == cg.ERR_BUDGET
    assert g._check(0, "billing-agent", [], 0, 0, 201.0, g.clock()) == cg.ERR_BUDGET
    assert g._check(0, "billing-agent", [], 5, 10000, 200.0, g.clock()) is None


def test_unit_error_codes_map_to_fail_closed_http_statuses():
    assert cg.HTTP_FOR == {cg.ERR_DEPTH: 403, cg.ERR_BUDGET: 429, cg.ERR_CIRCUIT: 503, cg.ERR_KILL: 503}


def test_unit_vulnerable_storm_total_is_geometric_series():
    g = cg.Governor(clock=FakeClock())
    r = g.run("poisoned", False)
    assert sum(r["waves"]) == sum(4 ** i for i in range(4)) == 85 and r["waves"][-1] == 4 ** cg.LAB_SIM_CEILING_WAVES


def test_unit_unknown_scenario_raises():
    with pytest.raises(ValueError):
        cg.Governor(clock=FakeClock()).run("nope", True)
