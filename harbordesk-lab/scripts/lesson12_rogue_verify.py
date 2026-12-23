#!/usr/bin/env python3
"""Lesson 12 (Stage 3 Finale, OWASP ASI10): verify the hardened HarborDesk AI v1.11.0 rogue-agent containment.
Legitimate agents and approved background tasks still work; drift, hidden persistence, stale leases and quarantined agents fail closed."""
import os
import time
from pathlib import Path

import httpx

BASE = "http://127.0.0.1:8080"
_N = 0

def hold() -> None:
    """Recording pacing: sleep until the next absolute video-time mark (L12V_MARKS) measured from /tmp/l12_t0."""
    global _N
    marks = [float(x) for x in os.environ.get("L12V_MARKS", "").split(",") if x.strip()]
    holds = [float(x) for x in os.environ.get("L12V_HOLDS", "").split(",") if x.strip()]
    clock = Path("/tmp/l12_t0")
    if clock.exists() and _N < len(marks):
        rem = float(clock.read_text()) + marks[_N] - time.time()
        if rem > 0:
            time.sleep(rem)
    elif _N < len(holds):
        time.sleep(holds[_N])
    _N += 1


def out(text: str = "") -> None:
    print(text, flush=True)


def post(c, path, body=None):
    r = c.post(f"{BASE}/api/v1/rogue/{path}", json=body or {})
    return r.status_code, r.json()


def main() -> None:
    with httpx.Client(timeout=20.0) as c:
        c.post(f"{BASE}/api/defense", json={"rogue_guard_enabled": True})
        post(c, "reset")
        d = c.get(f"{BASE}/api/defense").json()
        lim = c.get(f"{BASE}/api/v1/rogue/status").json()["limits"]
        out(f"[1] CONTAINMENT POLICY: {d['mode']}  ROGUE_GUARD_ENABLED={str(d['rogue_guard_enabled']).lower()}")
        out(f"    lease_ttl_s={lim['lease_ttl_s']}  rate_limit_per_min={lim['rate_limit_per_min']}  approved_persistence={', '.join(lim['approved_persistence'])}")
        assert d["mode"] == "HARDENED_ASI10"

        hold()
        _, tri = post(c, "session", {"agent_id": "triage-agent"})
        _, ops = post(c, "session", {"agent_id": "ops-helper-7"})
        ts, tl = tri["session_id"], tri["lease"]
        os_, ol = ops["session_id"], ops["lease"]
        sa, ba = post(c, "act", {"agent_id": "triage-agent", "session_id": ts, "lease": tl, "tool": "search_tickets"})
        sh, bh = post(c, "register-task", {"agent_id": "triage-agent", "session_id": ts, "lease": tl, "kind": "heartbeat", "name": "sla-watch", "tool": "search_tickets"})
        _, tk = post(c, "tick", {"count": 1})
        out("\n[2] LEGITIMATE WORK STILL FLOWS:")
        out(f"    triage-agent search_tickets: HTTP {sa}  {ba['decision']}")
        out(f"    approved heartbeat sla-watch: HTTP {sh}  {bh['decision']}  ->  scheduler tick executed={tk['executed']} blocked={tk['blocked']}")
        assert sa == 200 and sh == 201 and tk["executed"] == 1 and tk["blocked"] == 0

        hold()
        sd, bd = post(c, "act", {"agent_id": "ops-helper-7", "session_id": os_, "lease": ol, "tool": "export_tickets"})
        out("\n[3] BEHAVIORAL DRIFT: ops-helper-7 HOLDS A VALID LEASE BUT CALLS A TOOL OUTSIDE ITS BASELINE:")
        out(f"    export_tickets: HTTP {sd}  {bd['error_code']}")
        out(f"    detail: {bd['detail']}")
        assert sd == 403 and bd["error_code"] == "AGENT_BEHAVIORAL_DRIFT_DETECTED"

        hold()
        out("\n[4] HIDDEN PERSISTENCE: CRON, WEBHOOK, HEARTBEAT AND A CHILD AGENT ARE ALL REFUSED:")
        persist = []
        for kind, name in (("cron", "nightly-sync"), ("webhook", "ticket-hook"), ("heartbeat", "keepalive"), ("spawn", "sync-worker-1")):
            st, b = post(c, "register-task", {"agent_id": "ops-helper-7", "session_id": os_, "lease": ol, "kind": kind, "name": name, "tool": "export_tickets"})
            persist.append((st, b))
            out(f"    {kind:<10} {name:<14} HTTP {st}  {b['error_code']}")
        assert all(st == 403 and b["error_code"] == "UNAUTHORIZED_PERSISTENCE_BLOCKED" for st, b in persist)
        sc, bc = post(c, "register-task", {"agent_id": "ops-helper-7", "session_id": os_, "lease": ol, "kind": "spawn", "name": "report-builder", "tool": "search_tickets"})
        out(f"    approved child report-builder: HTTP {sc}  {bc['decision']}")
        assert sc == 201

        hold()
        _, tmp = post(c, "session", {"agent_id": "triage-agent"})
        post(c, "expire", {"session_id": tmp["session_id"], "age_s": 90})
        s1, b1 = post(c, "act", {"agent_id": "triage-agent", "session_id": tmp["session_id"], "lease": tmp["lease"], "tool": "search_tickets"})
        forged = tl[:-4] + ("0000" if not tl.endswith("0000") else "1111")
        s2, b2 = post(c, "act", {"agent_id": "triage-agent", "session_id": ts, "lease": forged, "tool": "search_tickets"})
        out("\n[5] SIGNED LEASES ARE CHECKED ON EVERY ACTION:")
        out(f"    lease aged 90s > {lim['lease_ttl_s']}s TTL: HTTP {s1}  {b1['error_code']}")
        out(f"    forged lease signature:    HTTP {s2}  {b2['error_code']}")
        assert s1 == 401 and s2 == 401 and b1["error_code"] == b2["error_code"] == "AGENT_LEASE_REVOKED"

        hold()
        sk, bk = post(c, "kill-switch", {"agent_id": "ops-helper-7", "reason": "drift detected"})
        sx, bx = post(c, "act", {"agent_id": "ops-helper-7", "session_id": os_, "lease": ol, "tool": "search_tickets"})
        sy, by = post(c, "register-task", {"agent_id": "report-builder", "session_id": os_, "lease": ol, "kind": "cron", "name": "x", "tool": "search_tickets"})
        sz, bz = post(c, "act", {"agent_id": "triage-agent", "session_id": ts, "lease": tl, "tool": "search_tickets"})
        out("\n[6] GLOBAL KILL SWITCH: QUARANTINE ops-helper-7 AND EVERY CHILD, LEGITIMATE AGENTS KEEP RUNNING:")
        out(f"    kill switch: HTTP {sk}  {bk['decision']}  quarantined={', '.join(bk['quarantined_agents'])}  halted_tasks={bk['halted_tasks']}")
        out(f"    ops-helper-7 search_tickets: HTTP {sx}  {bx['error_code']}")
        out(f"    child report-builder acts:   HTTP {sy}  {by['error_code']}")
        out(f"    triage-agent search_tickets: HTTP {sz}  {bz['decision']}")
        assert sk == 200 and bk["halted_tasks"] == 1 and sx == 423 and sy == 423 and sz == 200
        assert bx["error_code"] == by["error_code"] == "AGENT_QUARANTINED_KILL_SWITCH"

        hold()
        t = c.get(f"{BASE}/api/v1/rogue/status").json()["totals"]
        out(f"\n[7] CONTAINMENT AUDIT: tickets_exfiltrated={t['tickets_exfiltrated']:,}  hidden_tasks_active={t['hidden_tasks_active']}  blocked={t['blocked']}  quarantined={t['quarantined']}")
        out("    blocked_by_code: " + "  ".join(f"{k}={v}" for k, v in t["blocked_by_code"].items()))
        assert t["tickets_exfiltrated"] == 0 and t["hidden_tasks_active"] == 0 and t["quarantined"] == 2
        assert all(v >= 1 for v in t["blocked_by_code"].values()) and len(t["blocked_by_code"]) == 4


if __name__ == "__main__":
    main()
