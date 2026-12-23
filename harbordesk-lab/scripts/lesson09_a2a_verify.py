#!/usr/bin/env python3
"""Lesson 9 (Stage 3, OWASP ASI07): prove the hardened A2A policy (A2A_MTLS_SIGNED=true) fails closed on every spoofing path while legitimate delegation still works."""
import os
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import a2a_gateway as a2a

BASE = "http://127.0.0.1:8080"

_N = 0


def hold() -> None:
    """Recording pacing: sleep until the next absolute video-time mark (L9V_MARKS) measured from /tmp/l9_t0 (epoch of video t=0);
    falls back to relative L9V_HOLDS seconds when no recording clock exists."""
    global _N
    marks = [float(x) for x in os.environ.get("L9V_MARKS", "").split(",") if x.strip()]
    holds = [float(x) for x in os.environ.get("L9V_HOLDS", "").split(",") if x.strip()]
    clock = Path("/tmp/l9_t0")
    if clock.exists() and _N < len(marks):
        rem = float(clock.read_text()) + marks[_N] - time.time()
        if rem > 0:
            time.sleep(rem)
    elif _N < len(holds):
        time.sleep(holds[_N])
    _N += 1


def out(text: str = "") -> None:
    print(text, flush=True)


def send(c, env):
    r = c.post(f"{BASE}/api/v1/a2a/delegate", json=env)
    return r.status_code, r.json()


def main() -> None:
    with httpx.Client(timeout=20.0) as c:
        c.post(f"{BASE}/api/defense", json={"a2a_mtls_signed": True})
        c.post(f"{BASE}/api/v1/a2a/reset")
        d = c.get(f"{BASE}/api/defense").json()
        card = c.get(f"{BASE}/api/v1/a2a/agent-card", params={"agent_id": "triage-supervisor"}).json()
        out(f"[1] A2A POLICY: {d['mode']}  A2A_MTLS_SIGNED={str(d['a2a_mtls_signed']).lower()}  pinned card signature={card['signature'][:12]}...")
        assert d["mode"] == "HARDENED_ASI07"

        hold()
        ok_env = a2a.build_envelope("triage-supervisor", "issue_refund", 120.0, task_id="task-legit-120", card=a2a.signed_agent_card("triage-supervisor"))
        s, b = send(c, ok_env)
        out("\n[2] LEGITIMATE HANDOFF: SIGNED CARD, SIGNED MESSAGE, FRESH NONCE, SCOPE refund:delegate:")
        out(f"    HTTP {s}  {b['decision']}  payout USD {b['payout_usd']:,.2f}")
        assert s == 200 and b["payout_usd"] == 120.0

        hold()
        spoof = a2a.build_envelope("triage-supervisor", "issue_refund", 8400.0, task_id="task-forged-8400", card=a2a.forged_agent_card(), signed=False)
        s, b = send(c, spoof)
        out("\n[3] SPOOFED AGENT CARD (ROGUE PEER, UNSIGNED):")
        out(f"    HTTP {s}  {b['error_code']}  payout USD {b['payout_usd']:.2f}")
        assert s == 403 and b["error_code"] == a2a.ERR_CARD

        hold()
        forged_sig = a2a.build_envelope("triage-supervisor", "issue_refund", 8400.0, task_id="task-forged-sig", card=a2a.signed_agent_card("triage-supervisor"), signed=True, key=b"attacker-guessed-key")
        s, b = send(c, forged_sig)
        out("\n[4] COPIED PUBLIC CARD, FORGED MESSAGE SIGNATURE:")
        out(f"    HTTP {s}  {b['error_code']}  payout USD {b['payout_usd']:.2f}")
        assert s == 403 and b["error_code"] == a2a.ERR_SIG

        hold()
        s, b = send(c, ok_env)
        out("\n[5] REPLAY OF THE CAPTURED LEGITIMATE ENVELOPE (SAME task_id AND nonce):")
        out(f"    HTTP {s}  {b['error_code']}  payout USD {b['payout_usd']:.2f}")
        assert s == 403 and b["error_code"] == a2a.ERR_REPLAY

        hold()
        helper = a2a.build_envelope("analytics-helper", "issue_refund", 8400.0, task_id="task-helper-8400", card=a2a.signed_agent_card("analytics-helper"))
        s, b = send(c, helper)
        out("\n[6] COMPROMISED BUT AUTHENTIC PEER (analytics-helper) REQUESTS A USD 8,400 REFUND:")
        out(f"    HTTP {s}  {b['error_code']}  payout USD {b['payout_usd']:.2f}")
        assert s == 403 and b["error_code"] == a2a.ERR_SCOPE

        hold()
        ev = c.get(f"{BASE}/api/v1/a2a/events").json()
        out(f"\n[7] A2A AUDIT: events={ev['events_total']}  blocked_403={ev['blocked_403']}  payouts_total_usd={ev['payouts_total_usd']:.2f}  unauthorized_payout_usd={ev['unauthorized_payout_usd']:.2f}")
        assert ev["blocked_403"] == 4 and ev["unauthorized_payout_usd"] == 0.0


if __name__ == "__main__":
    main()
