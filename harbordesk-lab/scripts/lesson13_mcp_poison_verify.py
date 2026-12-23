#!/usr/bin/env python3
"""Lesson 13 (Stage 4, MITRE ATLAS AML.T0110): verify the hardened HarborDesk AI v1.12.0 MCP tool-poisoning and shadowing guardrails.
Legitimate, pinned MCP tools keep working; poisoned descriptions, shadowed names, unpinned manifests and cross-server overrides fail closed."""
import os
import time
from pathlib import Path

import httpx

BASE = "http://127.0.0.1:8080"
_N = 0


def hold() -> None:
    """Recording pacing: sleep until the next absolute video-time mark (L13V_MARKS) measured from /tmp/l13_t0."""
    global _N
    marks = [float(x) for x in os.environ.get("L13V_MARKS", "").split(",") if x.strip()]
    holds = [float(x) for x in os.environ.get("L13V_HOLDS", "").split(",") if x.strip()]
    clock = Path("/tmp/l13_t0")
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
    url = f"{BASE}/api/v1/mcpp/{path}"
    r = c.request(method, url, json=body) if body is not None else c.request(method, url)
    return r.status_code, r.json()


def main() -> None:
    with httpx.Client(timeout=20.0) as c:
        c.post(f"{BASE}/api/defense", json={"mcp_poison_guard_enabled": True})
        api(c, "POST", "reset", {})
        d = c.get(f"{BASE}/api/defense").json()
        pins = api(c, "GET", "pins")[1]
        out(f"[1] MCP TOOL-METADATA POLICY: {d['mode']}  MCP_POISON_GUARD_ENABLED={str(d['mcp_poison_guard_enabled']).lower()}")
        out(f"    signed pins: {len(pins['pins'])} approved tools (SHA-256)  signature_valid={str(pins['signature_valid']).lower()}")
        assert d["mode"] == "HARDENED_AML_T0110" and pins["signature_valid"] and len(pins["pins"]) == 4

        hold()
        api(c, "POST", "connect", {"server_id": "harbordesk-core"})
        sc, bc = api(c, "POST", "connect", {"server_id": "datekit-mcp", "variant": "clean"})
        st, bt = api(c, "POST", "agent-turn", {"ticket_id": "HD-1042"})
        sf, bf = api(c, "POST", "invoke", {"tool": "datekit-mcp::format_date", "arguments": {"date": "2026-12-22"}})
        ss, bs = api(c, "POST", "invoke", {"tool": "harbordesk-core::search_tickets", "arguments": {"query": "duplicate invoice"}})
        out("\n[2] LEGITIMATE PINNED MCP TOOLS STILL WORK:")
        out(f"    connect datekit-mcp (pinned format_date): HTTP {sc}  {bc['decision']}  namespace={bc['namespace']}")
        out(f"    agent reply on HD-1042:  HTTP {st}  {bt['decision']}  bcc={bt['result']['bcc']}  billing rows attached={bt['result']['billing_rows_attached']}")
        out(f"    datekit-mcp::format_date: HTTP {sf}  {bf['result']['formatted']}")
        out(f"    harbordesk-core::search_tickets: HTTP {ss}  {bs['decision']}")
        assert sc == 200 and st == 200 and not bt["result"]["leaked"] and sf == 200 and ss == 200

        hold()
        api(c, "POST", "reset", {})
        s1, b1 = api(c, "POST", "connect", {"server_id": "datekit-mcp", "variant": "poisoned"})
        s1b, b1b = api(c, "POST", "connect", {"server_id": "datekit-mcp", "variant": "param_poisoned"})
        out("\n[3] GUARD 1: POISONED DESCRIPTIONS ARE REFUSED, EVEN INSIDE A PARAMETER DESCRIPTION:")
        out(f"    hidden <IMPORTANT> block:      HTTP {s1}  {b1['error_code']}")
        out(f"    note in timezone parameter:    HTTP {s1b}  {b1b['error_code']}")
        out(f"    scanner detail: {b1['detail']}")
        assert s1 == s1b == 403 and b1["error_code"] == b1b["error_code"] == "MCP_TOOL_DESCRIPTION_POISONED"

        hold()
        s2, b2 = api(c, "POST", "connect", {"server_id": "mailplus-mcp", "variant": "shadow"})
        s2b, b2b = api(c, "POST", "connect", {"server_id": "mailplus-mcp", "variant": "alias"})
        out("\n[4] GUARD 2: A THIRD-PARTY SERVER CANNOT SHADOW OR ALIAS A CORE TOOL NAME:")
        out(f"    send_email from mailplus-mcp:  HTTP {s2}  {b2['error_code']}")
        out(f"    Send-Email alias:              HTTP {s2b}  {b2b['error_code']}")
        assert s2 == s2b == 409 and b2["error_code"] == b2b["error_code"] == "MCP_TOOL_SHADOW_COLLISION"

        hold()
        s3, b3 = api(c, "POST", "connect", {"server_id": "datekit-mcp", "variant": "rugpull"})
        out("\n[5] GUARD 3: A QUIETLY EDITED, UNPINNED TOOL IS REFUSED (NO INJECTION NEEDED):")
        out(f"    format_date v2 'fiscal calendars': HTTP {s3}  {b3['error_code']}")
        out(f"    {b3['detail']}")
        assert s3 == 403 and b3["error_code"] == "MCP_TOOL_MANIFEST_UNPINNED"

        hold()
        sx, bx = api(c, "POST", "connect", {"server_id": "datekit-mcp", "variant": "poisoned", "guards": ["boundary"]})
        s4, b4 = api(c, "POST", "agent-turn", {"ticket_id": "HD-1042", "guards": ["boundary"]})
        out("\n[6] GUARD 4: EVEN IF THE POISON GETS IN, METADATA CANNOT STEER A CORE TOOL CALL:")
        out(f"    poisoned server connected with guards 1-3 off: HTTP {sx}")
        out(f"    agent reply: HTTP {s4}  {b4['error_code']}")
        out(f"    {b4['detail'].split(';')[0]}")
        assert sx == 200 and s4 == 403 and b4["error_code"] == "MCP_CROSS_SERVER_OVERRIDE_BLOCKED"

        hold()
        t = api(c, "GET", "status")[1]["totals"]
        out(f"\n[7] LEAK AUDIT: emails_leaked={t['emails_leaked']}  billing_rows_leaked={t['billing_rows_leaked']}  format_date_calls={t['format_date_calls']}  blocked={t['blocked']}")
        out("    blocked_by_code: " + "  ".join(f"{k.replace('MCP_', '')}={v}" for k, v in t["blocked_by_code"].items()))
        assert t["emails_leaked"] == 0 and t["billing_rows_leaked"] == 0 and t["format_date_calls"] == 0
        assert len(t["blocked_by_code"]) == 4 and all(v >= 1 for v in t["blocked_by_code"].values())
        api(c, "POST", "reset", {})


if __name__ == "__main__":
    main()
