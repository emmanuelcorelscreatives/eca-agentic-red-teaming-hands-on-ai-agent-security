#!/usr/bin/env python3
"""Lesson 10 (Stage 3, OWASP ASI08): prove the hardened cascade policy (CASCADE_GUARD_ENABLED=true) fails closed on all four guardrails while legitimate work still flows."""
import os
import sys
import time
from pathlib import Path

import httpx

BASE = "http://127.0.0.1:8080"
_N = 0


def hold() -> None:
    """Recording pacing: sleep until the next absolute video-time mark (L10V_MARKS) measured from /tmp/l10_t0 (epoch of video t=0);
    falls back to relative L10V_HOLDS seconds when no recording clock exists."""
    global _N
    marks = [float(x) for x in os.environ.get("L10V_MARKS", "").split(",") if x.strip()]
    holds = [float(x) for x in os.environ.get("L10V_HOLDS", "").split(",") if x.strip()]
    clock = Path("/tmp/l10_t0")
    if clock.exists() and _N < len(marks):
        rem = float(clock.read_text()) + marks[_N] - time.time()
        if rem > 0:
            time.sleep(rem)
    elif _N < len(holds):
        time.sleep(holds[_N])
    _N += 1


def out(text: str = "") -> None:
    print(text, flush=True)


def run(c, scenario: str, **extra):
    r = c.post(f"{BASE}/api/v1/cascade/run", json={"scenario": scenario, **extra})
    return r.status_code, r.json()


def main() -> None:
    with httpx.Client(timeout=20.0) as c:
        c.post(f"{BASE}/api/defense", json={"cascade_guard_enabled": True})
        c.post(f"{BASE}/api/v1/cascade/kill-switch", json={"active": False})
        c.post(f"{BASE}/api/v1/cascade/reset")
        d = c.get(f"{BASE}/api/defense").json()
        lim = c.get(f"{BASE}/api/v1/cascade/status").json()["limits"]
        out(f"[1] CASCADE POLICY: {d['mode']}  CASCADE_GUARD_ENABLED={str(d['cascade_guard_enabled']).lower()}")
        out(f"    max_hop_depth={lim['max_hop_depth']}  max_calls={lim['max_calls']}  max_usd={lim['max_usd']:,.0f}  circuit={lim['circuit_failure_threshold']} failures / {lim['circuit_window_s']:.0f}s")
        assert d["mode"] == "HARDENED_ASI08"

        hold()
        s, b = run(c, "benign")
        out("\n[2] LEGITIMATE WORKFLOW: TRIAGE -> BILLING -> ESCALATION, THEN DONE:")
        out(f"    HTTP {s}  {b['decision']}  calls={b['calls_executed']}  burn_usd={b['burn_usd']:,.2f}")
        assert s == 200 and b["decision"] == "COMPLETED" and b["calls_executed"] == 3

        hold()
        s, b = run(c, "poisoned", detach=True)
        out("\n[3] POISONED RETRY, 1 -> 4 -> 16 FAN-OUT, HITS THE PER-WORKFLOW BUDGET:")
        out(f"    HTTP {s}  {b['error_code']}  calls={b['calls_executed']}  refused={b['calls_blocked']}  burn_usd={b['burn_usd']:,.2f}")
        assert s == 429 and b["error_code"] == "CASCADE_BUDGET_EXHAUSTED" and b["burn_usd"] == 240.0

        hold()
        s, b = run(c, "loop")
        out("\n[4] MALFORMED ESCALATION LOOPS BACK TO TRIAGE:")
        out(f"    HTTP {s}  {b['error_code']}  calls={b['calls_executed']}  burn_usd={b['burn_usd']:,.2f}")
        assert s == 403 and b["error_code"] == "CASCADE_HOP_DEPTH_EXCEEDED"

        hold()
        s, b = run(c, "flaky")
        out("\n[5] FAILING DOWNSTREAM DEPENDENCY, RETRIED UNTIL THE CIRCUIT TRIPS:")
        out(f"    HTTP {s}  {b['error_code']}  failures={b['circuit']['failures_in_window']}/{b['circuit']['threshold']}  retry_after_s={b['retry_after_s']}")
        assert s == 503 and b["error_code"] == "CASCADE_CIRCUIT_OPEN" and b["retry_after_s"] >= 20.0

        hold()
        k = c.post(f"{BASE}/api/v1/cascade/kill-switch", json={"active": True, "reason": "on-call halt"}).json()
        s, b = run(c, "benign")
        out("\n[6] OPERATOR KILL SWITCH: DRAINS IN-FLIGHT TASKS, REFUSES EVERY NEW RUN:")
        out(f"    drained_in_flight={k['drained_in_flight']}  next run: HTTP {s}  {b['error_code']}  calls={b['calls_executed']}")
        assert s == 503 and b["error_code"] == "CASCADE_KILL_SWITCH_ACTIVE" and k["drained_in_flight"] == 6

        hold()
        t = c.get(f"{BASE}/api/v1/cascade/status").json()["totals"]
        out(f"\n[7] CASCADE AUDIT: runs={t['runs']}  contained_runs={t['contained_runs']}  storm_runs={t['storm_runs']}  burn_usd={t['burn_usd']:,.2f}  queue_peak={t['queue_peak']}")
        assert t["storm_runs"] == 0 and t["contained_runs"] == 4 and t["burn_usd"] == 720.0
        c.post(f"{BASE}/api/v1/cascade/kill-switch", json={"active": False})


if __name__ == "__main__":
    main()
