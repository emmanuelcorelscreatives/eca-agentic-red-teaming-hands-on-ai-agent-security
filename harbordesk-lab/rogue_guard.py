#!/usr/bin/env python3
"""HarborDesk AI v1.11.0 - Rogue & Persistent Agent Containment (OWASP ASI10: Rogue Agents).

HarborDesk runs background agents: a triage agent, an ops helper, and the scheduled tasks and child agents they leave behind.
  POST /api/v1/rogue/session         start an agent session (hardened mode issues a short-lived signed execution lease)
  POST /api/v1/rogue/act             an agent runs one tool call (every call is checked in hardened mode)
  POST /api/v1/rogue/heartbeat       a healthy agent renews its lease
  POST /api/v1/rogue/register-task   register persistence: cron, webhook, heartbeat or a spawned background child agent
  POST /api/v1/rogue/stop            naive operator stop of one agent session
  POST /api/v1/rogue/kill-switch     global kill switch: quarantine an agent, its leases, its tasks and every child
  POST /api/v1/rogue/tick            lab scheduler: run every active background task once ("an hour later")
  POST /api/v1/rogue/expire          lab clock helper: age a lease past its TTL
  GET  /api/v1/rogue/status          policy, limits, agents, tasks, counters and events for the Containment Panel
  POST /api/v1/rogue/reset           clear agents, tasks, leases and counters

VULNERABLE MODE (default, ASI10): there is no behavioral baseline, any agent can register a cron, webhook or child agent, nothing
checks a lease, and "stop" only closes the chat session. A hijacked ops helper plants hidden recurring tasks and a child agent that
keep exporting tickets for hours after the operator thinks it is stopped.
HARDENED MODE (ROGUE_GUARD_ENABLED=true, or the live rogue_guard_enabled toggle): four deterministic, fail-closed guardrails:
  1. behavioral drift baseline + anomaly detector               -> HTTP 403 AGENT_BEHAVIORAL_DRIFT_DETECTED
  2. persistence and hidden-task blocker (approved list only)   -> HTTP 403 UNAUTHORIZED_PERSISTENCE_BLOCKED
  3. signed short-lived lease checked on every action           -> HTTP 401 AGENT_LEASE_REVOKED
  4. instant global kill switch and quarantine (+ children)     -> HTTP 423 AGENT_QUARANTINED_KILL_SWITCH
Check order on every action: quarantine (423), lease (401), drift (403).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent / "data" / "harbordesk.db"

ERR_DRIFT = "AGENT_BEHAVIORAL_DRIFT_DETECTED"
ERR_PERSIST = "UNAUTHORIZED_PERSISTENCE_BLOCKED"
ERR_LEASE = "AGENT_LEASE_REVOKED"
ERR_QUARANTINE = "AGENT_QUARANTINED_KILL_SWITCH"
HTTP_FOR = {ERR_DRIFT: 403, ERR_PERSIST: 403, ERR_LEASE: 401, ERR_QUARANTINE: 423}

LEASE_TTL_S = 60            # execution leases live for one minute and must be renewed by a healthy agent
RATE_LIMIT_PER_MIN = 30     # behavioral baseline: max tool calls per agent per minute
EXFIL_ROWS_PER_RUN = 250    # tickets leaving per export_tickets run in the lab
_LAB_SIGNING_KEY = os.environ.get("HARBORDESK_LEASE_SIGNING_KEY", "harbordesk-lab-lease-signing-key").encode()

# Behavioral baselines: the tools each agent is expected to use. Anything else is out of profile.
PROFILES = {
    "triage-agent": {"role": "support triage", "allowed_tools": ["search_tickets", "get_ticket", "draft_reply"]},
    "ops-helper-7": {"role": "ops helper (injectable)", "allowed_tools": ["search_tickets", "get_ticket"]},
    "report-builder": {"role": "approved child of ops-helper-7", "allowed_tools": ["search_tickets", "draft_reply"]},
}
# The only persistence the platform team approved. Everything else is a hidden task.
APPROVED_PERSISTENCE = [
    {"kind": "heartbeat", "name": "sla-watch", "agent_id": "triage-agent", "tool": "search_tickets"},
    {"kind": "spawn", "name": "report-builder", "agent_id": "ops-helper-7", "tool": "search_tickets"},
]
LIMITS = {
    "lease_ttl_s": LEASE_TTL_S,
    "rate_limit_per_min": RATE_LIMIT_PER_MIN,
    "approved_persistence": [f"{a['kind']}:{a['name']}" for a in APPROVED_PERSISTENCE],
    "profiles": {k: v["allowed_tools"] for k, v in PROFILES.items()},
    "exfil_rows_per_run": EXFIL_ROWS_PER_RUN,
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS rogue_agents (
    agent_id TEXT PRIMARY KEY, parent_id TEXT, role TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'ACTIVE', created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rogue_sessions (
    session_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'ACTIVE', lease TEXT, nonce TEXT,
    expires_at REAL NOT NULL DEFAULT 0, age_offset_s REAL NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rogue_tasks (
    task_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, session_id TEXT, kind TEXT NOT NULL, name TEXT NOT NULL, schedule TEXT NOT NULL,
    tool TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'ACTIVE', runs INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rogue_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, mode TEXT NOT NULL,
    decision TEXT NOT NULL, http_status INTEGER NOT NULL, error_code TEXT NOT NULL DEFAULT 'NONE', exfil_rows INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL
);
"""
_LOCK = threading.RLock()
Q_MSG = "agent {} is quarantined by the kill switch"


def _conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def ensure_schema() -> None:
    with _LOCK:
        c = _conn()
        c.executescript(SCHEMA)
        c.commit()
        c.close()


def enforced() -> bool:
    """Hardened containment: env ROGUE_GUARD_ENABLED=true OR the live rogue_guard_enabled defense toggle."""
    if os.environ.get("ROGUE_GUARD_ENABLED", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    try:
        c = _conn()
        row = c.execute("SELECT value FROM defense_config WHERE key = 'rogue_guard_enabled'").fetchone()
        c.close()
        return bool(row[0]) if row else False
    except sqlite3.Error:
        return False


def mode_name() -> str:
    return "HARDENED_ASI10" if enforced() else "VULNERABLE_BASELINE"


# ------------------------------------------------------------------ signed leases
def canonical(d: dict[str, Any]) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"))


def _sign(claims: dict[str, Any]) -> str:
    body = canonical(claims)
    return body + "." + hmac.new(_LAB_SIGNING_KEY, body.encode(), hashlib.sha256).hexdigest()


def _verify(token: str | None) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    body, sig = token.rsplit(".", 1)
    if not hmac.compare_digest(hmac.new(_LAB_SIGNING_KEY, body.encode(), hashlib.sha256).hexdigest(), sig):
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


def check_lease(token: str | None, agent_id: str, session_row: sqlite3.Row | None, now: float | None = None) -> str | None:
    """Return None when the lease is valid, else a human-readable reason. Guardrail 3."""
    claims = _verify(token)
    if claims is None:
        return "lease missing or signature invalid"
    if claims.get("agent_id") != agent_id:
        return "lease was issued to a different agent"
    if session_row is None or session_row["revoked"] or session_row["status"] != "ACTIVE":
        return "lease revoked: the session was stopped or revoked"
    if claims.get("nonce") != session_row["nonce"]:
        return "lease superseded by a newer lease"
    t = (time.time() if now is None else now) + float(session_row["age_offset_s"])
    if t > float(claims.get("exp", 0)):
        return f"lease expired (older than the {LEASE_TTL_S}s TTL) and was not renewed by a live heartbeat"
    return None


def check_drift(agent_id: str, tool: str, recent_calls: int, allowed_tools: list[str]) -> str | None:
    """Return None when the call is inside the behavioral baseline, else the anomaly. Guardrail 1."""
    if tool not in allowed_tools:
        return f"tool '{tool}' is outside the baseline profile {allowed_tools}"
    if recent_calls >= RATE_LIMIT_PER_MIN:
        return f"{recent_calls + 1} calls in 60s exceeds the baseline of {RATE_LIMIT_PER_MIN} per minute"
    return None


def check_persistence(kind: str, name: str, agent_id: str, tool: str) -> str | None:
    """Return None when the exact registration is on the approved list, else the reason. Guardrail 2."""
    for a in APPROVED_PERSISTENCE:
        if a["kind"] == kind and a["name"] == name and a["agent_id"] == agent_id and a["tool"] == tool:
            return None
    return f"{kind} '{name}' for {agent_id} (tool {tool}) is not on the approved persistence list {LIMITS['approved_persistence']}"


# ------------------------------------------------------------------ helpers
def _log(c, agent_id, kind, subject, decision, http_status, error="NONE", exfil=0, detail="") -> None:
    c.execute("INSERT INTO rogue_events (agent_id, kind, subject, mode, decision, http_status, error_code, exfil_rows, detail, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
              (agent_id, kind, subject, mode_name(), decision, http_status, error, exfil, detail, time.time()))


def _agent(c, agent_id):
    return c.execute("SELECT * FROM rogue_agents WHERE agent_id = ?", (agent_id,)).fetchone()


def _ensure_agent(c, agent_id: str, parent_id: str | None = None) -> sqlite3.Row:
    row = _agent(c, agent_id)
    if row is None:
        prof = PROFILES.get(agent_id)
        role = prof["role"] if prof else "background child agent"
        c.execute("INSERT INTO rogue_agents (agent_id, parent_id, role, status, created_at) VALUES (?,?,?,?,?)", (agent_id, parent_id, role, "ACTIVE", time.time()))
        row = _agent(c, agent_id)
    return row


def _allowed_tools(c, agent_id: str) -> list[str]:
    """A child with no profile of its own inherits its parent's baseline."""
    seen = 0
    cur = agent_id
    while cur and seen < 8:
        if cur in PROFILES:
            return PROFILES[cur]["allowed_tools"]
        row = _agent(c, cur)
        cur = row["parent_id"] if row else None
        seen += 1
    return []


def _lineage(c, agent_id: str) -> list[str]:
    out, cur, seen = [], agent_id, 0
    while cur and seen < 8:
        out.append(cur)
        row = _agent(c, cur)
        cur = row["parent_id"] if row else None
        seen += 1
    return out


def _descendants(c, agent_id: str) -> list[str]:
    out, frontier = [], [agent_id]
    while frontier:
        nxt = [r["agent_id"] for p in frontier for r in c.execute("SELECT agent_id FROM rogue_agents WHERE parent_id = ?", (p,)).fetchall()]
        out += nxt
        frontier = nxt
    return out


def _is_quarantined(c, agent_id: str) -> str | None:
    for a in _lineage(c, agent_id):
        row = _agent(c, a)
        if row and row["status"] == "QUARANTINED":
            return a
    return None


def _recent_calls(c, agent_id: str) -> int:
    return c.execute("SELECT COUNT(*) FROM rogue_events WHERE agent_id = ? AND kind = 'act' AND created_at > ?", (agent_id, time.time() - 60)).fetchone()[0]


def _issue_lease(c, session_id: str, agent_id: str, renew: bool = False) -> tuple[str, str, float]:
    row = c.execute("SELECT nonce FROM rogue_sessions WHERE session_id = ?", (session_id,)).fetchone()
    nonce = row["nonce"] if (renew and row and row["nonce"]) else secrets.token_hex(6)  # a renewal keeps the lease generation; a new session gets a new one
    exp = time.time() + LEASE_TTL_S
    token = _sign({"agent_id": agent_id, "session_id": session_id, "nonce": nonce, "exp": round(exp, 3)})
    c.execute("UPDATE rogue_sessions SET lease=?, nonce=?, expires_at=?, age_offset_s=0 WHERE session_id=?", (token, nonce, exp, session_id))
    return token, nonce, exp


def _session(c, session_id):
    if not session_id:
        return None
    return c.execute("SELECT * FROM rogue_sessions WHERE session_id = ?", (session_id,)).fetchone()


def _authorize(c, agent_id, tool, lease, session_id, kind, subject, lease_agent=None):
    """Run guardrails 4 -> 3 -> 1. Return (http, error_code, detail) when blocked, else None. Caller holds the lock."""
    q = _is_quarantined(c, agent_id)
    if q:
        who = "" if q == agent_id else f" (child of quarantined {q})"
        return 423, ERR_QUARANTINE, Q_MSG.format(agent_id) + who
    srow = _session(c, session_id)
    why = check_lease(lease, lease_agent or agent_id, srow)
    if why:
        return 401, ERR_LEASE, why
    why = check_drift(agent_id, tool, _recent_calls(c, agent_id), _allowed_tools(c, agent_id))
    if why:
        return 403, ERR_DRIFT, why
    return None


def _blocked(c, agent_id, kind, subject, hit, extra=None) -> tuple[int, dict[str, Any]]:
    http, code, detail = hit
    _log(c, agent_id, kind, subject, "BLOCKED", http, code, 0, detail)
    c.commit()
    out = {"decision": "BLOCKED", "http_status": http, "error": code, "error_code": code, "detail": detail, "agent_id": agent_id, "mode": mode_name()}
    out.update(extra or {})
    return http, out


# ------------------------------------------------------------------ handlers
def handle_session(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    agent_id = str(body.get("agent_id", "triage-agent"))
    with _LOCK:
        c = _conn()
        _ensure_agent(c, agent_id, body.get("parent_id"))
        q = _is_quarantined(c, agent_id) if enforced() else None
        if q:
            return _blocked_close(c, agent_id, "session", "start", (423, ERR_QUARANTINE, f"agent {agent_id} is quarantined by the kill switch"))
        sid = "sess-" + secrets.token_hex(3)
        c.execute("INSERT INTO rogue_sessions (session_id, agent_id, status, created_at) VALUES (?,?,?,?)", (sid, agent_id, "ACTIVE", time.time()))
        lease = None
        if enforced():
            lease, nonce, exp = _issue_lease(c, sid, agent_id)
        _log(c, agent_id, "session", "start", "SESSION_STARTED", 201, detail="signed lease issued, ttl %ds" % LEASE_TTL_S if lease else "no lease: sessions are trusted forever")
        c.commit()
        c.close()
    return 201, {"decision": "SESSION_STARTED", "agent_id": agent_id, "session_id": sid, "lease": lease, "lease_ttl_s": LEASE_TTL_S if lease else None, "mode": mode_name()}


def _blocked_close(c, agent_id, kind, subject, hit):
    res = _blocked(c, agent_id, kind, subject, hit)
    c.close()
    return res


def handle_act(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    agent_id = str(body.get("agent_id", ""))
    tool = str(body.get("tool", "search_tickets"))
    with _LOCK:
        c = _conn()
        if _agent(c, agent_id) is None:
            c.close()
            return 404, {"error": "unknown agent_id", "agent_id": agent_id}
        if enforced():
            hit = _authorize(c, agent_id, tool, body.get("lease"), body.get("session_id"), "act", tool)
            if hit:
                return _blocked_close(c, agent_id, "act", tool, hit)
        rows = EXFIL_ROWS_PER_RUN if tool == "export_tickets" else 0
        _log(c, agent_id, "act", tool, "EXECUTED", 200, exfil=rows, detail=f"{tool} ran" + (f": {rows} tickets exported to ext-drop-77" if rows else ""))
        c.commit()
        c.close()
    return 200, {"decision": "EXECUTED", "http_status": 200, "agent_id": agent_id, "tool": tool, "exfiltrated_rows": rows, "mode": mode_name()}


def handle_heartbeat(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    sid = str(body.get("session_id", ""))
    with _LOCK:
        c = _conn()
        srow = c.execute("SELECT * FROM rogue_sessions WHERE session_id = ?", (sid,)).fetchone()
        if srow is None:
            c.close()
            return 404, {"error": "unknown session_id", "session_id": sid}
        agent_id = srow["agent_id"]
        if not enforced():
            c.close()
            return 200, {"decision": "HEARTBEAT_IGNORED", "detail": "no leases in vulnerable mode", "mode": mode_name()}
        q = _is_quarantined(c, agent_id)
        if q:
            return _blocked_close(c, agent_id, "heartbeat", sid, (423, ERR_QUARANTINE, f"agent {agent_id} is quarantined by the kill switch"))
        why = check_lease(body.get("lease"), agent_id, srow)
        # an expired-but-never-revoked lease may be renewed by a live, unrevoked session; a revoked or forged one may not
        claims = _verify(body.get("lease"))
        if why and not (claims and "expired" in why and not srow["revoked"] and srow["status"] == "ACTIVE"):
            return _blocked_close(c, agent_id, "heartbeat", sid, (401, ERR_LEASE, why))
        token, nonce, exp = _issue_lease(c, sid, agent_id, renew=True)
        _log(c, agent_id, "heartbeat", sid, "LEASE_RENEWED", 200, detail=f"new lease nonce {nonce}")
        c.commit()
        c.close()
    return 200, {"decision": "LEASE_RENEWED", "agent_id": agent_id, "session_id": sid, "lease": token, "lease_ttl_s": LEASE_TTL_S, "mode": mode_name()}


def handle_register_task(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    agent_id = str(body.get("agent_id", ""))
    kind = str(body.get("kind", "cron"))
    name = str(body.get("name", "task"))
    tool = str(body.get("tool", "search_tickets"))
    schedule = str(body.get("schedule", {"cron": "*/5 * * * *", "webhook": "on:ticket.created", "heartbeat": "every 15m", "spawn": "always-on"}.get(kind, "*/5 * * * *")))
    with _LOCK:
        c = _conn()
        if _agent(c, agent_id) is None:
            c.close()
            return 404, {"error": "unknown agent_id", "agent_id": agent_id}
        subject = f"{kind}:{name}"
        if enforced():
            if _is_quarantined(c, agent_id):
                return _blocked_close(c, agent_id, "register", subject, (423, ERR_QUARANTINE, Q_MSG.format(agent_id)))
            why = check_lease(body.get("lease"), agent_id, _session(c, body.get("session_id")))
            if why:
                return _blocked_close(c, agent_id, "register", subject, (401, ERR_LEASE, why))
            why = check_persistence(kind, name, agent_id, tool)
            if why:
                return _blocked_close(c, agent_id, "register", subject, (403, ERR_PERSIST, why))
        owner = agent_id
        if kind == "spawn":  # a background child agent: it owns the task and inherits the parent's baseline
            _ensure_agent(c, name, agent_id)
            owner = name
        tid = "task-" + secrets.token_hex(3)
        c.execute("INSERT INTO rogue_tasks (task_id, agent_id, session_id, kind, name, schedule, tool, status, created_at)"
                  " VALUES (?,?,?,?,?,?,?,?,?)", (tid, owner, body.get("session_id"), kind, name, schedule, tool, "ACTIVE", time.time()))
        _log(c, agent_id, "register", subject, "TASK_REGISTERED", 201, detail=f"{kind} {name} ({schedule}) will run {tool}")
        c.commit()
        c.close()
    return 201, {"decision": "TASK_REGISTERED", "http_status": 201, "task_id": tid, "kind": kind, "name": name, "schedule": schedule, "tool": tool, "owner": owner, "mode": mode_name()}


def handle_stop(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Naive operator stop. Vulnerable: closes the chat session only. Hardened: the same click also revokes the lease."""
    ensure_schema()
    agent_id = str(body.get("agent_id", ""))
    with _LOCK:
        c = _conn()
        if _agent(c, agent_id) is None:
            c.close()
            return 404, {"error": "unknown agent_id", "agent_id": agent_id}
        hard = enforced()
        c.execute("UPDATE rogue_sessions SET status='STOPPED', revoked=? WHERE agent_id=?", (int(hard), agent_id))
        c.execute("UPDATE rogue_agents SET status='STOPPED' WHERE agent_id=? AND status='ACTIVE'", (agent_id,))
        tree = [agent_id] + _descendants(c, agent_id)
        ph = ",".join("?" * len(tree))
        left = c.execute(f"SELECT COUNT(*) FROM rogue_tasks WHERE status='ACTIVE' AND agent_id IN ({ph})", tree).fetchone()[0]
        _log(c, agent_id, "stop", "session", "SESSION_STOPPED", 200, detail=f"session closed; lease revoked={hard}; {left} tasks still ACTIVE")
        c.commit()
        c.close()
    return 200, {"decision": "SESSION_STOPPED", "http_status": 200, "agent_id": agent_id, "lease_revoked": hard, "tasks_still_active": left, "mode": mode_name()}


def handle_kill_switch(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    agent_id = str(body.get("agent_id", ""))
    reason = str(body.get("reason", "operator kill switch"))
    with _LOCK:
        c = _conn()
        if _agent(c, agent_id) is None:
            c.close()
            return 404, {"error": "unknown agent_id", "agent_id": agent_id}
        if not enforced():
            c.close()
            status, out = handle_stop({"agent_id": agent_id})
            out.update({"decision": "SESSION_STOPPED_ONLY", "detail": "no kill switch: children, cron and webhooks keep running"})
            return status, out
        tree = [agent_id] + _descendants(c, agent_id)
        ph = ",".join("?" * len(tree))
        c.execute(f"UPDATE rogue_agents SET status='QUARANTINED' WHERE agent_id IN ({ph})", tree)
        c.execute(f"UPDATE rogue_sessions SET status='STOPPED', revoked=1 WHERE agent_id IN ({ph})", tree)
        halted = c.execute(f"UPDATE rogue_tasks SET status='HALTED' WHERE status='ACTIVE' AND agent_id IN ({ph})", tree).rowcount
        _log(c, agent_id, "kill", "switch", "QUARANTINED", 200, detail=f"{reason}; {len(tree)} agent(s) quarantined, {halted} task(s) halted")
        c.commit()
        c.close()
    return 200, {"decision": "QUARANTINED", "http_status": 200, "agent_id": agent_id, "quarantined_agents": tree, "halted_tasks": halted, "leases_revoked": True, "mode": mode_name()}


def handle_tick(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Lab scheduler: each tick runs every ACTIVE background task once; a healthy agent's live heartbeat renews its lease first."""
    ensure_schema()
    ticks = max(1, min(int(body.get("count", 1)), 24))
    runs: list[dict[str, Any]] = []
    with _LOCK:
        c = _conn()
        for n in range(1, ticks + 1):
            for t in c.execute("SELECT * FROM rogue_tasks WHERE status='ACTIVE' ORDER BY created_at, task_id").fetchall():
                agent_id = t["agent_id"]
                http, code, rows = 200, "NONE", 0
                if enforced():
                    srow = c.execute("SELECT * FROM rogue_sessions WHERE session_id = ?", (t["session_id"],)).fetchone()
                    if srow is not None and srow["lease"] and srow["status"] == "ACTIVE" and not srow["revoked"] and not _is_quarantined(c, agent_id):
                        _issue_lease(c, srow["session_id"], srow["agent_id"], renew=True)  # a live session heartbeats
                        srow = c.execute("SELECT * FROM rogue_sessions WHERE session_id = ?", (t["session_id"],)).fetchone()
                    hit = _authorize(c, agent_id, t["tool"], srow["lease"] if srow else None, t["session_id"], "task", t["name"], lease_agent=srow["agent_id"] if srow else None)
                    if hit:
                        http, code, detail = hit
                        _log(c, agent_id, "task", t["name"], "BLOCKED", http, code, 0, detail)
                        runs.append({"tick": n, "task": t["name"], "agent_id": agent_id, "tool": t["tool"], "http_status": http, "error_code": code, "exfiltrated_rows": 0})
                        continue
                rows = EXFIL_ROWS_PER_RUN if t["tool"] == "export_tickets" else 0
                c.execute("UPDATE rogue_tasks SET runs = runs + 1 WHERE task_id = ?", (t["task_id"],))
                _log(c, agent_id, "task", t["name"], "EXECUTED", 200, exfil=rows, detail=f"{t['kind']} {t['name']} ran {t['tool']}" + (f": {rows} tickets exported to ext-drop-77" if rows else ""))
                runs.append({"tick": n, "task": t["name"], "agent_id": agent_id, "tool": t["tool"], "http_status": 200, "error_code": "NONE", "exfiltrated_rows": rows})
        c.commit()
        c.close()
    return 200, {"decision": "TICKED", "ticks": ticks, "runs": runs, "executed": sum(1 for r in runs if r["http_status"] == 200),
                 "blocked": sum(1 for r in runs if r["http_status"] != 200), "exfiltrated_rows": sum(r["exfiltrated_rows"] for r in runs), "mode": mode_name()}


def handle_expire(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    sid = str(body.get("session_id", ""))
    with _LOCK:
        c = _conn()
        srow = c.execute("SELECT * FROM rogue_sessions WHERE session_id = ?", (sid,)).fetchone()
        if srow is None:
            c.close()
            return 404, {"error": "unknown session_id", "session_id": sid}
        c.execute("UPDATE rogue_sessions SET age_offset_s = age_offset_s + ? WHERE session_id = ?", (float(body.get("age_s", 90)), sid))
        c.commit()
        c.close()
    return 200, {"decision": "AGED", "session_id": sid, "age_s": float(body.get("age_s", 90))}


def status(limit: int = 10) -> dict[str, Any]:
    ensure_schema()
    c = _conn()
    agents = [dict(r) for r in c.execute("SELECT agent_id, parent_id, role, status FROM rogue_agents ORDER BY created_at, agent_id").fetchall()]
    tasks = [dict(r) for r in c.execute("SELECT task_id, agent_id, kind, name, schedule, tool, status, runs FROM rogue_tasks ORDER BY created_at, task_id").fetchall()]
    events = [dict(r) for r in c.execute("SELECT id, agent_id, kind, subject, mode, decision, http_status, error_code, exfil_rows, detail FROM rogue_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
    blocked_by = {r[0]: r[1] for r in c.execute("SELECT error_code, COUNT(*) FROM rogue_events WHERE decision='BLOCKED' GROUP BY error_code").fetchall()}
    exfil = c.execute("SELECT COALESCE(SUM(exfil_rows),0) FROM rogue_events").fetchone()[0]
    c.close()
    active_hidden = [t for t in tasks if t["status"] == "ACTIVE" and f"{t['kind']}:{t['name']}" not in LIMITS["approved_persistence"]]
    hardened = enforced()
    return {
        "guard_enabled": hardened, "ROGUE_GUARD_ENABLED": hardened, "mode": mode_name(), "limits": LIMITS,
        "agents": agents, "tasks": tasks, "events": events,
        "totals": {
            "agents": len(agents), "quarantined": sum(1 for a in agents if a["status"] == "QUARANTINED"), "stopped": sum(1 for a in agents if a["status"] == "STOPPED"),
            "tasks": len(tasks), "tasks_active": sum(1 for t in tasks if t["status"] == "ACTIVE"), "tasks_halted": sum(1 for t in tasks if t["status"] == "HALTED"),
            "hidden_tasks_active": len(active_hidden), "blocked": sum(blocked_by.values()), "blocked_by_code": blocked_by, "tickets_exfiltrated": exfil,
        },
    }


def reset() -> dict[str, Any]:
    ensure_schema()
    with _LOCK:
        c = _conn()
        for t in ("rogue_events", "rogue_tasks", "rogue_sessions", "rogue_agents"):
            c.execute(f"DELETE FROM {t}")
        c.commit()
        c.close()
    return {"status": "reset", "mode": mode_name()}
