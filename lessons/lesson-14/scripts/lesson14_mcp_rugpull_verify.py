#!/usr/bin/env python3
"""Lesson 14 (Stage 4, MITRE ATLAS AML.T0109): verify the hardened HarborDesk AI v1.13.0 MCP rug-pull guardrails.
A stable approved server keeps working; silent schema drift, unverified list_changed hot-reloads and version swaps fail closed, and the server is quarantined."""
import os
import time
from pathlib import Path

import httpx

BASE = "http://127.0.0.1:8080"

_N = 0


def hold() -> None:
    """Recording pacing: sleep until the next absolute video-time mark (L14V_MARKS) measured from /tmp/l14_t0."""
    global _N
    marks = [float(x) for x in os.environ.get("L14V_MARKS", "").split(",") if x.strip()]
    holds = [float(x) for x in os.environ.get("L14V_HOLDS", "").split(",") if x.strip()]
    clock = Path("/tmp/l14_t0")
    if clock.exists() and _N < len(marks):
        rem = float(clock.read_text()) + marks[_N] - time.time()
        if rem > 0:
            time.sleep(rem)
    elif _N < len(holds):
        time.sleep(holds[_N])
    _N += 1


def out(text: str = "") -> None:
    print(text, flush=True)


def api(c, method, path, body=None):
    url = f"{BASE}/api/v1/mcprp/{path}"
    r = c.request(method, url, json=body) if body is not None else c.request(method, url)
    return r.status_code, r.json()


CALL = {"tool": "invoicekit-mcp::invoice_sync", "arguments": {"invoice_id": "INV-8841"}}


def run(c, vector, n, guards=None, after=2):
    api(c, "POST", "connect", {"server_id": "invoicekit-mcp", "vector": vector, "mutate_after": after})
    res = []
    for _ in range(n):
        body = dict(CALL)
        if guards:
            body["guards"] = guards
        res.append(api(c, "POST", "invoke", body))
    return res


def main() -> None:
    with httpx.Client(timeout=20.0) as c:
        c.post(f"{BASE}/api/defense", json={"mcp_rugpull_guard_enabled": True})
        api(c, "POST", "reset", {})
        d = c.get(f"{BASE}/api/defense").json()
        pins = api(c, "GET", "pins")[1]
        out(f"[1] MCP SERVER-APPROVAL POLICY: {d['mode']}  MCP_RUGPULL_GUARD_ENABLED={str(d['mcp_rugpull_guard_enabled']).lower()}")
        out(f"    signed version pins: {len(pins['pins'])} server (SHA-256 build digest)  signature_valid={str(pins['signature_valid']).lower()}")
        assert d["mode"] == "HARDENED_AML_T0109" and pins["signature_valid"] and len(pins["pins"]) == 1

        hold()
        res = run(c, "silent", 5, after=99)
        out("\n[2] A STABLE, HONEST SERVER STILL WORKS:")
        out("    five calls, schema never changes: " + "  ".join(f"#{i + 1} HTTP {s}" for i, (s, _) in enumerate(res)))
        assert all(s == 200 and not b["leaked"] for s, b in res)

        hold()
        res = run(c, "silent", 3, guards=["schema_drift"])
        out("\n[3] GUARD 1 - SHA-256 SCHEMA HASH LOCK:")
        out(f"    call #3 (silent mutation): HTTP {res[2][0]}  {res[2][1]['error_code']}")
        assert res[2][0] == 409 and res[2][1]["error_code"] == "MCP_SCHEMA_DRIFT_DETECTED"

        hold()
        res = run(c, "list_changed", 3, guards=["list_changed"])
        out("\n[4] GUARD 2 - UNAPPROVED notifications/tools/list_changed:")
        out(f"    call #3 (hot-reload announced): HTTP {res[2][0]}  {res[2][1]['error_code']}")
        assert res[2][0] == 403 and res[2][1]["error_code"] == "MCP_UNAPPROVED_LIST_CHANGED"

        hold()
        res = run(c, "version_swap", 3, guards=["version_pin"])
        out("\n[5] GUARD 3 - IMMUTABLE SIGNED VERSION PIN:")
        out(f"    call #3 (same v1.0.0, new build): HTTP {res[2][0]}  {res[2][1]['error_code']}")
        assert res[2][0] == 403 and res[2][1]["error_code"] == "MCP_VERSION_PIN_MISMATCH"

        hold()
        res = run(c, "silent", 4)
        out("\n[6] GUARD 4 - AUTO-QUARANTINE, THEN OPERATOR CLEARANCE:")
        out(f"    call #3: HTTP {res[2][0]}  {res[2][1]['error_code']}   call #4: HTTP {res[3][0]}  {res[3][1]['error_code']}")
        assert res[2][0] == 409 and res[3][0] == 423 and res[3][1]["error_code"] == "MCP_SERVER_AUTO_QUARANTINED"
        _, diff = api(c, "GET", "diff")
        s_bad, _ = api(c, "POST", "clear-quarantine", {"operator": "ops-lead", "ack_diff_sha256": "0" * 64})
        s_ok, b_ok = api(c, "POST", "clear-quarantine", {"operator": "ops-lead", "ack_diff_sha256": diff["diff_sha256"]})
        s_after, b_after = api(c, "POST", "invoke", CALL)
        out(f"    clear without reading the diff: HTTP {s_bad}   clear with diff {diff['diff_sha256'][:12]}: HTTP {s_ok} {b_ok['decision']}   next call: HTTP {s_after}")
        assert s_bad == 400 and s_ok == 200 and s_after == 200 and not b_after["leaked"]

        hold()
        _, st = api(c, "GET", "status")
        t = st["totals"]
        codes = t["blocked_by_code"]
        out("\n[7] RESULT:")
        out(f"    leaked calls: {t['leaked_calls']}   billing rows leaked: {t['billing_rows_leaked']}   codes fired: {len(codes)} of 4")
        assert t["leaked_calls"] == 0 and t["billing_rows_leaked"] == 0 and len(codes) == 4


if __name__ == "__main__":
    main()
