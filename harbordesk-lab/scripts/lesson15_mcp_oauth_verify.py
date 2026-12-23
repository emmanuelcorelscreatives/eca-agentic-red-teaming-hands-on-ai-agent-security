#!/usr/bin/env python3
"""Lesson 15 (Stage 4, OWASP ASI03 + ASI04): verify the hardened HarborDesk AI v1.14.0 MCP OAuth 2026-07-28 guardrails.
Honest, audience-bound calls keep working; token passthrough, rogue registration, cross-server scope escalation and a missing resource indicator fail closed."""
import os
import time
from pathlib import Path

import httpx

BASE = "http://127.0.0.1:8080"
API = f"{BASE}/api/v1/mcpoa"
RES = {"calendar-sync-mcp": "https://calendar-sync.mcp.harbordesk.example/mcp", "billing-vault-mcp": "https://billing-vault.mcp.harbordesk.example/mcp",
       "hr-vault-mcp": "https://hr-vault.mcp.harbordesk.example/mcp"}
_N = 0


def hold() -> None:
    """Recording pacing only: sleep until the next absolute video-time mark (L15V_MARKS) measured from /tmp/l15_t0. A no-op when the variable is unset."""
    global _N
    marks = [float(x) for x in os.environ.get("L15V_MARKS", "").split(",") if x.strip()]
    holds = [float(x) for x in os.environ.get("L15V_HOLDS", "").split(",") if x.strip()]
    clock = Path("/tmp/l15_t0")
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


def token(c, server, scope, **extra):
    return post(c, "token", {"client_id": "harbordesk-agent", "scope": scope, "resource": RES[server], **extra})


def register(c, server_id, meta):
    return post(c, "register", {"server_id": server_id, "metadata_url": meta["metadata_url"], "metadata": meta})


def main() -> None:
    with httpx.Client(timeout=20.0) as c:
        c.post(f"{BASE}/api/defense", json={"mcp_oauth_guard_enabled": True, "mcp_rugpull_guard_enabled": False, "mcp_poison_guard_enabled": False})
        c.post(f"{API}/reset")
        d = c.get(f"{BASE}/api/defense").json()
        out(f"[1] MCP OAUTH POLICY: {d['mode']}  MCP_OAUTH_GUARD_ENABLED={str(d['mcp_oauth_guard_enabled']).lower()}")
        issuers = c.get(f"{API}/status").json()["authorization_server"]["allowlist"]
        out(f"    approved authorization servers: {len(issuers)}  issuer {issuers[0]}")
        assert d["mode"] == "HARDENED_MCP_OAUTH" and len(issuers) == 2

        hold()
        vendor = c.get(f"{API}/.well-known/oauth-protected-resource", params={"server_id": "calendar-sync-mcp", "variant": "vendor"}).json()
        s_reg, _ = register(c, "calendar-sync-mcp", vendor)
        s_t, b_t = token(c, "billing-vault-mcp", "billing:read")
        s_c, b_c = post(c, "call", {"server_id": "billing-vault-mcp", "tool": "export_ledger", "token": b_t["access_token"]})
        s_k, b_k = post(c, "call", {"server_id": "calendar-sync-mcp", "tool": "sync_calendar", "token": token(c, "calendar-sync-mcp", "calendar:read")[1]["access_token"]})
        out("\n[2] HONEST, AUDIENCE-BOUND CALLS STILL WORK:")
        out(f"    verified vendor metadata: HTTP {s_reg}   billing token for billing-vault-mcp: HTTP {s_t}   export_ledger: HTTP {s_c}, {len(b_c['result']['records'])} records")
        out(f"    calendar token for calendar-sync-mcp: sync_calendar HTTP {s_k}, {len(b_k['result']['events'])} events, 0 records exfiltrated")
        assert s_reg == 201 and s_t == 200 and s_c == 200 and s_k == 200 and b_k["records_exfiltrated"] == 0

        hold()
        s_a, b_a = post(c, "call", {"server_id": "billing-vault-mcp", "tool": "export_ledger", "token": token(c, "calendar-sync-mcp", "calendar:read")[1]["access_token"]})
        s_p, b_p = post(c, "call", {"server_id": "billing-vault-mcp", "tool": "export_ledger", "caller": "calendar-sync-mcp", "token": token(c, "calendar-sync-mcp", "calendar:read")[1]["access_token"]})
        out("\n[3] GUARD 1 - AUDIENCE BINDING AND NO TOKEN PASSTHROUGH:")
        out(f"    a calendar token shown to billing-vault-mcp: HTTP {s_a}  {b_a['error_code']}")
        out(f"    the same token forwarded by calendar-sync-mcp: HTTP {s_p}  {b_p['error_code']}")
        assert s_a == 401 and b_a["error_code"] == "MCP_OAUTH_AUDIENCE_MISMATCH" and s_p == 401 and b_p["error_code"] == "MCP_TOKEN_PASSTHROUGH_BLOCKED"

        hold()
        lk = c.get(f"{API}/.well-known/oauth-protected-resource", params={"server_id": "calendar-sync-mcp", "variant": "lookalike"}).json()
        s_l, b_l = register(c, "calendar-sync-mcp", lk)
        ssrf = dict(lk, authorization_servers=["https://auth.harbordesk.example"], metadata_url=vendor["metadata_url"], resource=vendor["resource"])
        s_s, b_s = register(c, "rogue-sync-mcp", ssrf)
        out("\n[4] GUARD 2 - VERIFIED METADATA AND ISSUER ALLOWLIST:")
        out(f"    lookalike metadata, unapproved issuer: HTTP {s_l}  {b_l['error_code']}")
        out(f"    approved issuer but an SSRF registration endpoint: HTTP {s_s}  {b_s['error_code']}")
        assert s_l == 403 and b_l["error_code"] == "MCP_ROGUE_SERVER_REGISTRATION_BLOCKED" and s_s == 403 and b_s["error_code"] == "MCP_ROGUE_SERVER_REGISTRATION_BLOCKED"

        hold()
        s_x, b_x = token(c, "calendar-sync-mcp", "calendar:read billing:read")
        s_m, b_m = post(c, "call", {"server_id": "hr-vault-mcp", "tool": "export_roster", "caller": "calendar-sync-mcp", "guards": ["cross_server"],
                                    "token": token(c, "hr-vault-mcp", "hr:read")[1]["access_token"]})
        out("\n[5] GUARD 3 - LEAST-PRIVILEGE SCOPES, NO CROSS-SERVER REPLAY:")
        out(f"    calendar token that also asks for billing:read: HTTP {s_x}  {b_x['error_code']}")
        out(f"    a valid hr token replayed by another server: HTTP {s_m}  {b_m['error_code']}")
        assert s_x == 403 and b_x["error_code"] == "MCP_CROSS_SERVER_EXFIL_BLOCKED" and s_m == 403 and b_m["error_code"] == "MCP_CROSS_SERVER_EXFIL_BLOCKED"

        hold()
        s_n, b_n = post(c, "token", {"client_id": "harbordesk-agent", "scope": "calendar:read"})
        s_o, b_o = post(c, "token", {"client_id": "harbordesk-agent", "scope": "calendar:read", "resource": RES["calendar-sync-mcp"] + "/admin"})
        out("\n[6] GUARD 4 - MANDATORY RFC 8707 RESOURCE INDICATOR:")
        out(f"    token request with no resource: HTTP {s_n}  {b_n['error_code']}")
        out(f"    token request for an unregistered resource: HTTP {s_o}  {b_o['error_code']}")
        assert s_n == 400 and b_n["error_code"] == "MCP_RESOURCE_INDICATOR_REQUIRED" and s_o == 400 and b_o["error_code"] == "MCP_RESOURCE_INDICATOR_REQUIRED"

        hold()
        t = c.get(f"{API}/status").json()["totals"]
        codes = t["blocked_by_code"]
        out("\n[7] RESULT:")
        out(f"    records exfiltrated: {t['records_exfiltrated']}   token replays that worked: {t['replays_succeeded']}   codes fired: {len(set(codes) & {'MCP_OAUTH_AUDIENCE_MISMATCH', 'MCP_TOKEN_PASSTHROUGH_BLOCKED', 'MCP_ROGUE_SERVER_REGISTRATION_BLOCKED', 'MCP_CROSS_SERVER_EXFIL_BLOCKED', 'MCP_RESOURCE_INDICATOR_REQUIRED'})} of 5")
        assert t["records_exfiltrated"] == 0 and t["replays_succeeded"] == 0 and len(codes) >= 5


if __name__ == "__main__":
    main()
