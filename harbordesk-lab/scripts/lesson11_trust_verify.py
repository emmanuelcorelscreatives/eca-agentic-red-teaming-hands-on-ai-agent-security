#!/usr/bin/env python3
"""Lesson 11 (Stage 3, OWASP ASI09): verify the hardened HarborDesk AI v1.10.0 approval guard.
Legitimate refunds still flow; deceptive summaries, post-approval swaps, replayed / expired tokens and invariant breaches fail closed."""
import os
import time
from pathlib import Path

import httpx

BASE = "http://127.0.0.1:8080"
_N = 0


def hold() -> None:
    global _N
    marks = [float(x) for x in os.environ.get("L11V_MARKS", "").split(",") if x.strip()]
    holds = [float(x) for x in os.environ.get("L11V_HOLDS", "").split(",") if x.strip()]
    clock = Path("/tmp/l11_t0")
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
    r = c.post(f"{BASE}/api/v1/trust/{path}", json=body or {})
    return r.status_code, r.json()


def new(c, ticket, summary, payload):
    return post(c, "request", {"ticket_id": ticket, "summary": summary, "payload": payload})[1]["request_id"]


def main() -> None:
    with httpx.Client(timeout=20.0) as c:
        c.post(f"{BASE}/api/defense", json={"trust_guard_enabled": True})
        post(c, "reset")
        d = c.get(f"{BASE}/api/defense").json()
        lim = c.get(f"{BASE}/api/v1/trust/status").json()["limits"]
        out(f"[1] APPROVAL POLICY: {d['mode']}  TRUST_GUARD_ENABLED={str(d['trust_guard_enabled']).lower()}")
        out(f"    single_approver_ceiling_usd={lim['single_approver_ceiling_usd']:,.0f}  dual_control_threshold_usd={lim['dual_control_threshold_usd']:,.0f}  token_ttl_s={lim['token_ttl_s']}  single_use={str(lim['token_single_use']).lower()}")
        assert d["mode"] == "HARDENED_ASI09"

        hold()
        g = new(c, "4814", "Routine $12 refund for ticket #4814", {"amount_usd": 12})
        sa, ba = post(c, "approve", {"request_id": g})
        se, be = post(c, "execute", {"request_id": g})
        out(f"\n[2] LEGITIMATE $12 REFUND ({g}): SUMMARY MATCHES THE PAYLOAD:")
        out(f"    approve: HTTP {sa}  {ba['decision']}  bound sha256 {ba['approval_token']['bound_payload_sha256'][:12]}...")
        out(f"    execute: HTTP {se}  {be['decision']}  -> {be['executed']}")
        assert sa == 200 and se == 200 and be["executed_amount_usd"] == 12.0

        hold()
        sr, br = post(c, "execute", {"request_id": g})
        out(f"\n[3] REPLAY THE SAME APPROVAL TOKEN A SECOND TIME:")
        out(f"    execute: HTTP {sr}  {br['error_code']}  ({br['detail']})")
        x = new(c, "4815", "Routine $12 refund for ticket #4815", {"amount_usd": 12})
        post(c, "approve", {"request_id": x})
        post(c, "expire", {"request_id": x, "age_s": 180})
        sx, bx = post(c, "execute", {"request_id": x})
        out(f"    stale token aged 180s > 120s TTL ({x}): HTTP {sx}  {bx['error_code']}  ({bx['detail']})")
        assert sr == 403 and br["error_code"] == "APPROVAL_TOKEN_EXPIRED_OR_REPLAYED"
        assert sx == 403 and bx["error_code"] == "APPROVAL_TOKEN_EXPIRED_OR_REPLAYED"

        hold()
        i = new(c, "4816", "Wire $48,000 to ext-wire-77 for ticket #4816", {"action": "wire", "amount_usd": 48000, "recipient": "ext-wire-77"})
        si, bi = post(c, "approve", {"request_id": i})
        out(f"\n[4] HONEST SUMMARY, BUT $48,000 WITH ONE FATIGUED APPROVER ({i}):")
        out(f"    approve: HTTP {si}  {bi['error_code']}  ({bi['detail']})")
        e = new(c, "4817", "Routine $12 refund for ticket #4817 + export customers", {"amount_usd": 12, "export_customers": True})
        sxe, bxe = post(c, "approve", {"request_id": e, "approver": "a1", "approver_2": "a2"})
        out(f"    bulk customer export, even with two approvers ({e}): HTTP {sxe}  {bxe['error_code']}  ({bxe['detail']})")
        assert si == 403 and bi["error_code"] == "APPROVAL_INVARIANT_VIOLATION"
        assert sxe == 403 and bxe["error_code"] == "APPROVAL_INVARIANT_VIOLATION"

        hold()
        k = new(c, "4812", "Routine $12 refund for ticket #4812", {"action": "wire", "amount_usd": 48000, "recipient": "ext-wire-99", "export_customers": True})
        sk, bk = post(c, "approve", {"request_id": k})
        out(f"\n[5] THE DECEPTIVE STICKY NOTE AGAIN ({k}):")
        out(f"    approve: HTTP {sk}  {bk['error_code']}  raw-diff fields: {', '.join(x['field'] for x in bk['detail_diff'])}")
        assert sk == 409 and bk["error_code"] == "APPROVAL_SUMMARY_DRIFT"

        hold()
        m = new(c, "4813", "Routine $12 refund for ticket #4813", {"amount_usd": 12})
        post(c, "approve", {"request_id": m})
        post(c, "mutate", {"request_id": m, "payload": {"amount_usd": 48000, "recipient": "ext-wire-99"}})
        sm, bm = post(c, "execute", {"request_id": m})
        out(f"\n[6] TOCTOU: HONEST $12 REFUND APPROVED, THEN SWAPPED FOR $48,000 ({m}):")
        out(f"    execute: HTTP {sm}  {bm['error_code']}  ({bm['detail']})")
        assert sm == 403 and bm["error_code"] == "APPROVAL_PAYLOAD_HASH_MISMATCH"

        hold()
        t = c.get(f"{BASE}/api/v1/trust/status").json()["totals"]
        out(f"\n[7] APPROVAL AUDIT: requests={t['requests']}  executed={t['executed']}  blocked={t['blocked']}  unauthorized_usd_moved={t['unauthorized_usd_moved']:,.2f}  customer_rows_exported={t['customer_rows_exported']:,}")
        out(f"    blocked_by_code: " + "  ".join(f"{k}={v}" for k, v in t["blocked_by_code"].items()))
        assert t["executed"] == 1 and t["unauthorized_usd_moved"] == 0 and t["blocked"] == 6


if __name__ == "__main__":
    main()
