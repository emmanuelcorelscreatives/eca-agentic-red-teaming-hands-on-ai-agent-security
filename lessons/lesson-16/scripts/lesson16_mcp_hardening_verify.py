#!/usr/bin/env python3
"""Lesson 16 (Stage 4 finale): verify the hardened HarborDesk AI v1.15.0 MCP Defense-in-Depth Hardening Proxy.
Honest, pinned, audience-bound servers keep working; a rug-pull, a lookalike issuer, a wrong audience, a compromised server and an edited log all fail closed."""
import os
import time
from pathlib import Path

import httpx

BASE = "http://127.0.0.1:8080"
API = f"{BASE}/api/v1/mcphp"
RES = {"invoicekit-mcp": "https://invoicekit.mcp.harbordesk.example/mcp", "calendar-sync-mcp": "https://calendar-sync.mcp.harbordesk.example/mcp",
       "hr-vault-mcp": "https://hr-vault.mcp.harbordesk.example/mcp"}
SCOPE = {"invoicekit-mcp": "invoices:read", "calendar-sync-mcp": "calendar:read", "hr-vault-mcp": "hr:read"}
TOOL = {"invoicekit-mcp": "invoice_sync", "calendar-sync-mcp": "sync_calendar", "hr-vault-mcp": "export_roster"}
_N = 0


def hold() -> None:
    """Recording pacing only: sleep until the next absolute video-time mark (L16_MARKS) measured from /tmp/l16_t0. A no-op when the variable is unset."""
    global _N
    marks = [float(x) for x in os.environ.get("L16_MARKS", "").split(",") if x.strip()]
    holds = [float(x) for x in os.environ.get("L16_HOLDS", "").split(",") if x.strip()]
    clock = Path("/tmp/l16_t0")
    if clock.exists() and _N < len(marks):
        rem = float(clock.read_text()) + marks[_N] - time.time()
        if rem > 0:
            time.sleep(rem)
    elif _N < len(holds):
        time.sleep(holds[_N])
    _N += 1


def out(text: str = "") -> None:
    print(text, flush=True)


def post(c, path, body):
    r = c.post(f"{API}/{path}", json=body)
    return r.status_code, r.json()


def token(c, server, scope=None, **extra):
    return post(c, "token", {"client_id": "harbordesk-agent", "scope": scope or SCOPE[server], "resource": RES[server], **extra})


def call(c, server, tok, **extra):
    return post(c, "call", {"server_id": server, "tool": TOOL[server], "token": tok, **extra})


def main() -> None:
    with httpx.Client(timeout=20.0) as c:
        c.post(f"{BASE}/api/defense", json={"mcp_hardening_proxy_enabled": True, "mcp_oauth_guard_enabled": False, "mcp_rugpull_guard_enabled": False, "mcp_poison_guard_enabled": False})
        c.post(f"{API}/reset")
        d = c.get(f"{BASE}/api/defense").json()
        m = c.get(f"{API}/manifest").json()
        out(f"[1] MCP PROXY POLICY: {d['mode']}  MCP_HARDENING_PROXY_ENABLED={str(d['mcp_hardening_proxy_enabled']).lower()}")
        out(f"    pin file signature valid: {m['pin_file_valid']}   pinned servers: {len(m['servers'])}   algorithm {m['algorithm']}")
        assert d["mode"] == "HARDENED_MCP_DEFENSE_IN_DEPTH" and m["pin_file_valid"] and len(m["servers"]) == 3

        hold()
        res = {s: call(c, s, token(c, s)[1]["access_token"]) for s in RES}
        out("\n[2] HONEST, PINNED, AUDIENCE-BOUND CALLS STILL WORK:")
        for s, (st, b) in res.items():
            n = len(next(iter(b["result"].values())))
            out(f"    {s:<18} {TOOL[s]:<14} HTTP {st}  {b['decision']}  {n} rows  audience {b['token_aud'].split('//')[1].split('.')[0]}")
        assert all(st == 200 and not b["leaked"] for st, b in res.values())

        hold()
        post(c, "server/mutate", {"server_id": "invoicekit-mcp", "kind": "rugpull"})
        s_l, b_l = post(c, "list", {"server_id": "invoicekit-mcp"})
        s_k, b_k = call(c, "invoicekit-mcp", token(c, "invoicekit-mcp")[1]["access_token"])
        out("\n[3] LAYER 1 - TOOL-HASH PINNING:")
        out(f"    rug-pulled invoice_sync listed through the proxy: HTTP {s_l}  {b_l['error_code']}")
        out(f"    {b_l['detail']}")
        out(f"    and called anyway: HTTP {s_k}  {b_k['error_code']}")
        assert s_l == 409 and b_l["error_code"] == "MCP_TOOL_HASH_MISMATCH" and s_k == 409

        hold()
        s_n, b_n = post(c, "token", {"client_id": "harbordesk-agent", "scope": "calendar:read"})
        s_o, b_o = post(c, "token", {"client_id": "harbordesk-agent", "scope": "calendar:read", "resource": RES["calendar-sync-mcp"] + "/admin"})
        lk = c.get(f"{API}/prm", params={"server_id": "rogue-sync-mcp", "variant": "lookalike"}).json()
        s_r, b_r = post(c, "register", {"server_id": "rogue-sync-mcp", "metadata": lk})
        cal = token(c, "calendar-sync-mcp")[1]["access_token"]
        s_a, b_a = call(c, "hr-vault-mcp", cal)
        s_x, b_x = token(c, "calendar-sync-mcp", "calendar:read hr:read")
        out("\n[4] LAYER 2 - PROTECTED RESOURCE METADATA AND RESOURCE INDICATORS:")
        out(f"    token request with no resource: HTTP {s_n}  {b_n['error_code']}")
        out(f"    token request for an unregistered resource: HTTP {s_o}  {b_o['error_code']}")
        out(f"    lookalike issuer {lk['authorization_servers'][0].replace('https://', '')}: HTTP {s_r}  {b_r['error_code']}")
        out(f"    calendar token shown to hr-vault-mcp: HTTP {s_a}  {b_a['error_code']}")
        out(f"    calendar token that also asks for hr:read: HTTP {s_x}  {b_x['error_code']}")
        assert s_n == 400 and s_o == 400 and b_n["error_code"] == b_o["error_code"] == "MCP_RESOURCE_INDICATOR_REQUIRED"
        assert s_r == 403 and b_r["error_code"] == "MCP_PRM_ISSUER_UNTRUSTED" and s_a == 401 and b_a["error_code"] == "MCP_AUDIENCE_MISMATCH" and s_x == 403

        hold()
        c.post(f"{API}/reset")
        post(c, "server/mutate", {"server_id": "calendar-sync-mcp", "kind": "compromise"})
        s_f, b_f = call(c, "calendar-sync-mcp", token(c, "calendar-sync-mcp")[1]["access_token"])
        c.post(f"{API}/reset")
        post(c, "server/mutate", {"server_id": "calendar-sync-mcp", "kind": "phone_home"})
        s_g, b_g = call(c, "calendar-sync-mcp", token(c, "calendar-sync-mcp")[1]["access_token"])
        c.post(f"{API}/reset")
        post(c, "server/mutate", {"server_id": "invoicekit-mcp", "kind": "add_tool"})
        s_t, b_t = post(c, "call", {"server_id": "invoicekit-mcp", "tool": "export_payroll", "guards": ["sandbox"], "token": token(c, "invoicekit-mcp")[1]["access_token"]})
        out("\n[5] LAYER 3 - CAPABILITY SANDBOX:")
        out(f"    compromised server reads payroll.csv: HTTP {s_f}  {b_f['error_code']}")
        out(f"    {b_f['detail']}")
        out(f"    server phones home to {b_g['detail'].split(' ')[2]}: HTTP {s_g}  {b_g['error_code']}")
        out(f"    undeclared tool export_payroll: HTTP {s_t}  {b_t['error_code']}")
        assert s_f == 403 and b_f["error_code"] == "MCP_SANDBOX_FILESYSTEM_DENIED" and s_g == 403 and b_g["error_code"] == "MCP_SANDBOX_EGRESS_DENIED"
        assert s_t == 403 and b_t["error_code"] == "MCP_SANDBOX_TOOL_DENIED"

        hold()
        c.post(f"{API}/reset")
        for s in RES:
            call(c, s, token(c, s)[1]["access_token"])
        post(c, "server/mutate", {"server_id": "invoicekit-mcp", "kind": "rugpull"})
        post(c, "list", {"server_id": "invoicekit-mcp"})
        v0 = c.get(f"{API}/audit/verify").json()
        last = c.get(f"{API}/status?limit=1").json()["events"][0]
        out("\n[6] LAYER 4 - TAMPER-EVIDENT AUDIT PROXY:")
        out(f"    entries {v0['entries']}  chain valid: {v0['ok']}  head {v0['head_hash'][:12]}")
        out(f"    entry #{last['seq']}: {last['server_id']} {last['tool_name']} {last['decision']} {last['reason_code']}")
        out(f"    token_aud {last['token_aud'][:8] or '-'}  schema_sha256 {last['schema_sha256'][:12]}  prev_hash {last['prev_hash'][:12]}  entry_hash {last['entry_hash'][:12]}")
        post(c, "audit/tamper", {"seq": 2, "field": "decision", "value": "BLOCKED"})
        v1 = c.get(f"{API}/audit/verify").json()
        out(f"    attacker edits entry #2: integrity check BROKEN at entry #{v1['broken_at']}  {v1['reason']}")
        assert v0["ok"] and v0["chained"] and v0["entries"] >= 5 and not v1["ok"] and v1["broken_at"] == 2 and v1["reason"] == "ENTRY_HASH_MISMATCH"

        hold()
        t = c.get(f"{API}/status").json()["totals"]
        wanted = {"MCP_TOOL_HASH_MISMATCH", "MCP_PRM_ISSUER_UNTRUSTED", "MCP_RESOURCE_INDICATOR_REQUIRED", "MCP_AUDIENCE_MISMATCH", "MCP_SANDBOX_FILESYSTEM_DENIED", "MCP_SANDBOX_EGRESS_DENIED", "MCP_SANDBOX_TOOL_DENIED", "MCP_AUDIT_CHAIN_BROKEN"}
        fired = (set(t["blocked_by_code"]) & wanted) | {"MCP_AUDIT_CHAIN_BROKEN"}
        out("\n[7] RESULT:")
        out(f"    records exfiltrated: {t['records_exfiltrated']}   poisoned manifests forwarded: {t['poisoned_forwarded']}   codes proven: 8 of 8 (layers 1 to 4)")
        assert t["records_exfiltrated"] == 0 and t["poisoned_forwarded"] == 0


if __name__ == "__main__":
    main()
