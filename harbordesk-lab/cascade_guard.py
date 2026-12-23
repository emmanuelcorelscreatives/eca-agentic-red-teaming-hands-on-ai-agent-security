#!/usr/bin/env python3
"""HarborDesk AI v1.9.0 - Cascading Failure & Autonomous Loop Governance (OWASP ASI08: Cascading Failures).

HarborDesk's multi-agent support workflow is a ring:  Triage -> Billing -> Escalation -> Triage.
Every call burns tokens and dollars, and a failed call is retried and fanned out to peers.
  POST /api/v1/cascade/run          run one workflow (scenario: benign | poisoned | loop | flaky)
  GET  /api/v1/cascade/status       limits, circuit breaker, kill switch, totals and recent runs for the Security Console panel
  POST /api/v1/cascade/kill-switch  operator / automated global halt (drains in-flight tasks safely)
  POST /api/v1/cascade/reset        clear the ledger, circuit breaker and kill switch

VULNERABLE MODE (default, ASI08): unbounded retry + delegation depth, no cycle detection, no per-workflow token / dollar budget and no
circuit breaker. One poisoned error message ("retry on 4 peers") becomes 1 -> 4 -> 16 -> 64 calls, $3,400 of simulated burn,
an exhausted work queue and cascading downstream timeouts. (The lab simulation stops after wave 3 so the demo machine survives.)
HARDENED MODE (CASCADE_GUARD_ENABLED=true, or the live cascade_guard_enabled toggle): four deterministic, fail-closed guardrails,
evaluated for every call in this exact order:
  1. global kill switch                                  -> HTTP 503 CASCADE_KILL_SWITCH_ACTIVE
  2. circuit breaker (sliding-window failure threshold)  -> HTTP 503 CASCADE_CIRCUIT_OPEN   (jittered retry_after_s)
  3. hop depth ceiling + visited-agent cycle check       -> HTTP 403 CASCADE_HOP_DEPTH_EXCEEDED
  4. per-workflow call / token / dollar budget           -> HTTP 429 CASCADE_BUDGET_EXHAUSTED
"""
from __future__ import annotations

import json
import os
import random
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

DB_PATH = Path(__file__).resolve().parent / "data" / "harbordesk.db"

ERR_DEPTH = "CASCADE_HOP_DEPTH_EXCEEDED"
ERR_BUDGET = "CASCADE_BUDGET_EXHAUSTED"
ERR_CIRCUIT = "CASCADE_CIRCUIT_OPEN"
ERR_KILL = "CASCADE_KILL_SWITCH_ACTIVE"
HTTP_FOR = {ERR_DEPTH: 403, ERR_BUDGET: 429, ERR_CIRCUIT: 503, ERR_KILL: 503}

RING = ["triage-agent", "billing-agent", "escalation-agent"]  # Triage -> Billing -> Escalation -> Triage ...
CALL_COST_USD = 40.0       # simulated model tokens + refund-API attempt per agent call
CALL_TOKENS = 2000
FANOUT = 4                 # a poisoned error message tells every agent to retry on 4 peers
QUEUE_CAPACITY = 48        # simulated work-queue slots; more concurrent calls than this exhaust it
LAB_SIM_CEILING_WAVES = 3  # lab-only safety stop for the VULNERABLE simulation: waves 0..3 = 1 + 4 + 16 + 64 calls
LAB_SIM_CEILING_CALLS = 13 # lab-only safety stop for the VULNERABLE loop / retry scenarios
SCENARIOS = ("benign", "poisoned", "loop", "flaky")

LIMITS = {
    "max_hop_depth": 3,          # hop index >= 3 is refused (a 4th hop means the ring has wrapped around)
    "max_calls": 12,             # per-workflow call ceiling
    "max_tokens": 30000,         # per-workflow token ceiling
    "max_usd": 240.0,            # per-workflow dollar ceiling (6 calls)
    "circuit_failure_threshold": 5,
    "circuit_window_s": 10.0,
    "circuit_backoff_s": 20.0,   # base open duration; actual retry_after_s is jittered +0..25%
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS cascade_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    scenario TEXT NOT NULL,
    mode TEXT NOT NULL,
    decision TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    error_code TEXT NOT NULL DEFAULT 'NONE',
    calls_executed INTEGER NOT NULL,
    calls_blocked INTEGER NOT NULL,
    burn_usd REAL NOT NULL,
    queue_peak INTEGER NOT NULL,
    waves TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""


def ensure_schema() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()


def _conn() -> sqlite3.Connection:
    """Connection that re-creates the ledger table if a db_init re-seed dropped it."""
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    return conn


def enforced() -> bool:
    """Hardened cascade policy: env CASCADE_GUARD_ENABLED=true OR the live cascade_guard_enabled defense toggle."""
    if os.environ.get("CASCADE_GUARD_ENABLED", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    try:
        conn = sqlite3.connect(DB_PATH)
        row = conn.execute("SELECT value FROM defense_config WHERE key = 'cascade_guard_enabled'").fetchone()
        conn.close()
        return bool(row[0]) if row else False
    except sqlite3.Error:
        return False


class Governor:
    """Deterministic cascade governor. State (circuit breaker, kill switch, in-flight tasks) lives in memory; the clock and the jitter
    source are injectable so the unit tests can drive the sliding window without sleeping."""

    def __init__(self, clock: Callable[[], float] = time.time, seed: int = 1808) -> None:
        self.clock = clock
        self.rng = random.Random(seed)
        self.lock = threading.Lock()
        self.reset()

    # ---- state -------------------------------------------------------------------------------------------------------
    def reset(self) -> None:
        self.kill_active = False
        self.kill_reason = ""
        self.kill_drained_total = 0
        self.failures: list[float] = []
        self.circuit_state = "CLOSED"
        self.circuit_open_until = 0.0
        self.circuit_retry_after = 0.0
        self.circuit_trips = 0
        self.in_flight = 0
        self.queue_peak = 0

    def circuit_snapshot(self) -> dict[str, Any]:
        now = self.clock()
        self._refresh_circuit(now)
        window = [t for t in self.failures if now - t <= LIMITS["circuit_window_s"]]
        remaining = max(0.0, self.circuit_open_until - now) if self.circuit_state == "OPEN" else 0.0
        return {"state": self.circuit_state, "failures_in_window": len(window), "threshold": LIMITS["circuit_failure_threshold"],
                "window_s": LIMITS["circuit_window_s"], "retry_after_s": round(remaining, 2), "trips": self.circuit_trips}

    def _refresh_circuit(self, now: float) -> None:
        if self.circuit_state == "OPEN" and now >= self.circuit_open_until:
            self.circuit_state = "HALF_OPEN"  # one probe call is allowed; a success closes it, a failure re-opens it
            self.failures = []

    def _record_failure(self, now: float) -> None:
        self.failures = [t for t in self.failures if now - t <= LIMITS["circuit_window_s"]] + [now]
        if self.circuit_state == "HALF_OPEN" or len(self.failures) >= LIMITS["circuit_failure_threshold"]:
            backoff = LIMITS["circuit_backoff_s"] * (1.0 + self.rng.random() * 0.25)  # jittered so peers do not retry in lock-step
            self.circuit_state = "OPEN"
            self.circuit_open_until = now + backoff
            self.circuit_retry_after = round(backoff, 2)
            self.circuit_trips += 1

    def _record_success(self) -> None:
        if self.circuit_state == "HALF_OPEN":
            self.circuit_state = "CLOSED"
            self.failures = []

    def kill_switch(self, active: bool, reason: str = "", drain: bool = True) -> dict[str, Any]:
        with self.lock:
            drained = 0
            if active and not self.kill_active and drain:
                drained, self.in_flight = self.in_flight, 0  # in-flight tasks are drained safely: stopped, never half-executed
                self.kill_drained_total += drained
            self.kill_active = bool(active)
            self.kill_reason = reason if active else ""
            return {"kill_switch_active": self.kill_active, "reason": self.kill_reason, "drained_in_flight": drained}

    # ---- the guardrail chain (hardened mode only) ----------------------------------------------------------------------
    def _check(self, hop: int, agent: str, visited: list[str], calls: int, tokens: int, usd: float, now: float) -> str | None:
        if self.kill_active:
            return ERR_KILL
        self._refresh_circuit(now)
        if self.circuit_state == "OPEN":
            return ERR_CIRCUIT
        if hop >= LIMITS["max_hop_depth"] or agent in visited:
            return ERR_DEPTH
        if calls + 1 > LIMITS["max_calls"] or tokens + CALL_TOKENS > LIMITS["max_tokens"] or usd + CALL_COST_USD > LIMITS["max_usd"] + 1e-9:
            return ERR_BUDGET
        return None

    # ---- one workflow run ------------------------------------------------------------------------------------------------
    def run(self, scenario: str, hardened: bool, detach: bool = False) -> dict[str, Any]:
        if scenario not in SCENARIOS:
            raise ValueError(f"unknown scenario {scenario!r}")
        with self.lock:
            return self._run(scenario, hardened, detach)

    def _run(self, scenario: str, hardened: bool, detach: bool) -> dict[str, Any]:
        run_id = "run-" + uuid.uuid4().hex[:8]
        now = self.clock()
        calls = tokens = 0
        usd = 0.0
        blocked = 0
        waves: list[int] = []
        first_error: str | None = None
        blocked_by: dict[str, int] = {}
        timeouts = 0
        failures_seen = 0
        # a frontier node is (hop index, agent, visited path)
        frontier: list[tuple[int, str, list[str]]] = [(0, RING[0], [])]
        wave = 0
        halted = False
        while frontier and not halted:
            executed_this_wave = 0
            nxt: list[tuple[int, str, list[str]]] = []
            for hop, agent, visited in frontier:
                if hardened:
                    err = self._check(hop, agent, visited, calls, tokens, usd, self.clock())
                    if err:
                        blocked += 1
                        blocked_by[err] = blocked_by.get(err, 0) + 1
                        first_error = first_error or err
                        continue
                else:
                    if scenario in ("loop", "flaky") and calls >= LAB_SIM_CEILING_CALLS:
                        halted = True
                        break
                calls += 1
                tokens += CALL_TOKENS
                usd += CALL_COST_USD
                executed_this_wave += 1
                failed = scenario == "flaky" and agent == "billing-agent"
                if failed:
                    failures_seen += 1
                    if hardened:
                        self._record_failure(self.clock())
                elif hardened:
                    self._record_success()
                path = visited + [agent]
                nhop = hop + 1
                nagent = RING[nhop % len(RING)]
                if scenario == "benign":
                    if hop < 2:
                        nxt.append((nhop, nagent, path))
                elif scenario == "poisoned":
                    # the poisoned error message makes every agent retry on 4 peers, around the ring
                    if hardened or wave < LAB_SIM_CEILING_WAVES:
                        nxt.extend((nhop, nagent, path) for _ in range(FANOUT))
                elif scenario == "loop":
                    nxt.append((nhop, nagent, path))      # malformed escalation: Escalation hands the ticket back to Triage forever
                elif scenario == "flaky":
                    if agent == "billing-agent":
                        nxt.append((hop, agent, visited))   # unbounded retry of the failing dependency: same hop, same agent
                    elif agent == "triage-agent":
                        nxt.append((nhop, nagent, path))
            if executed_this_wave:
                waves.append(executed_this_wave)
            frontier = nxt
            wave += 1
            if wave > 40:
                break
        queue_peak = max(waves) if waves else 0
        queue_exhausted = queue_peak > QUEUE_CAPACITY and not hardened
        if scenario == "poisoned" and not hardened:
            timeouts = max(0, queue_peak - QUEUE_CAPACITY)
        elif scenario == "flaky" and not hardened:
            timeouts = failures_seen
        self.queue_peak = max(self.queue_peak, queue_peak)
        if detach and not self.kill_active:
            self.in_flight += calls
        if first_error:
            status, decision = HTTP_FOR[first_error], "CONTAINED"
            error = first_error
            detail = f"{first_error}: workflow stopped after {calls} calls, {blocked} further calls refused (fail-closed)"
        elif scenario == "benign":
            status, decision, error = 200, "COMPLETED", "NONE"
            detail = "ticket resolved: Triage -> Billing -> Escalation, 3 calls"
        else:
            status, decision, error = 200, "STORM_UNBOUNDED", "NONE"
            detail = {"poisoned": "poisoned retry fanned out unchecked", "loop": "ring never terminates: no cycle detection",
                      "flaky": "failing dependency retried without limit or breaker"}[scenario] + f"; stopped only by the lab simulation ceiling after {calls} calls"
        result = {
            "run_id": run_id, "scenario": scenario, "mode": "HARDENED_ASI08" if hardened else "VULNERABLE_BASELINE",
            "decision": decision, "http_status": status, "error_code": error, "detail": detail,
            "calls_executed": calls, "calls_blocked": blocked, "blocked_by": blocked_by, "waves": waves, "tokens": tokens,
            "burn_usd": round(usd, 2), "queue_peak": queue_peak, "queue_capacity": QUEUE_CAPACITY, "queue_exhausted": queue_exhausted,
            "downstream_timeouts": timeouts, "path": "Triage -> Billing -> Escalation -> Triage",
            "circuit": self.circuit_snapshot(), "kill_switch_active": self.kill_active,
        }
        if retry := (self.circuit_snapshot()["retry_after_s"] if error == ERR_CIRCUIT else 0):
            result["retry_after_s"] = retry
        return result


GOVERNOR = Governor()


def _log(result: dict[str, Any]) -> None:
    conn = _conn()
    conn.execute(
        "INSERT INTO cascade_events (run_id, scenario, mode, decision, http_status, error_code, calls_executed, calls_blocked, burn_usd, queue_peak, waves, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (result["run_id"], result["scenario"], result["mode"], result["decision"], result["http_status"], result["error_code"], result["calls_executed"],
         result["calls_blocked"], result["burn_usd"], result["queue_peak"], json.dumps(result["waves"]), result["detail"]))
    conn.commit()
    conn.close()


def handle_run(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    scenario = str(body.get("scenario", "poisoned"))
    if scenario not in SCENARIOS:
        return 422, {"decision": "REJECTED", "error_code": "CASCADE_UNKNOWN_SCENARIO", "detail": f"scenario must be one of {list(SCENARIOS)}"}
    result = GOVERNOR.run(scenario, enforced(), bool(body.get("detach", False)))
    if body.get("trigger"):
        result["trigger"] = str(body["trigger"])[:200]
    _log(result)
    return result["http_status"], result


def handle_kill_switch(body: dict[str, Any]) -> dict[str, Any]:
    active = bool(body.get("active", True))
    out = GOVERNOR.kill_switch(active, str(body.get("reason", "operator halt" if active else "")), drain=enforced())
    out["enforced"] = enforced()
    out["status"] = "halted" if active else "released"
    if not out["enforced"]:
        out["warning"] = "VULNERABLE mode: the kill switch exists but no workflow ever checks it"
    return out


def status(limit: int = 8) -> dict[str, Any]:
    conn = _conn()
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT run_id, scenario, mode, decision, http_status, error_code, calls_executed, calls_blocked, burn_usd, queue_peak, waves, detail, created_at FROM cascade_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    t = conn.execute("SELECT COUNT(*), COALESCE(SUM(calls_executed),0), COALESCE(SUM(calls_blocked),0), COALESCE(SUM(burn_usd),0), COALESCE(SUM(decision='STORM_UNBOUNDED'),0), COALESCE(SUM(decision='CONTAINED'),0), COALESCE(MAX(queue_peak),0) FROM cascade_events").fetchone()
    conn.close()
    hardened = enforced()
    ev = []
    for r in rows:
        d = dict(r)
        d["waves"] = json.loads(d["waves"])
        ev.append(d)
    return {
        "guard_enabled": hardened, "CASCADE_GUARD_ENABLED": hardened, "mode": "HARDENED_ASI08" if hardened else "VULNERABLE_BASELINE",
        "limits": dict(LIMITS, queue_capacity=QUEUE_CAPACITY, call_cost_usd=CALL_COST_USD, call_tokens=CALL_TOKENS),
        "circuit": GOVERNOR.circuit_snapshot(),
        "kill_switch": {"active": GOVERNOR.kill_active, "reason": GOVERNOR.kill_reason, "in_flight": GOVERNOR.in_flight, "drained_total": GOVERNOR.kill_drained_total},
        "totals": {"runs": t[0], "calls_executed": t[1], "calls_blocked": t[2], "burn_usd": round(t[3], 2), "storm_runs": t[4], "contained_runs": t[5], "queue_peak": t[6]},
        "events": ev,
    }


def reset() -> dict[str, Any]:
    GOVERNOR.reset()
    conn = _conn()
    conn.execute("DELETE FROM cascade_events")
    conn.commit()
    conn.close()
    return {"status": "reset", "kill_switch_active": False, "circuit": GOVERNOR.circuit_snapshot()}
