# Lesson 16 (Stage 4 Finale): Hardening MCP Deployments: Tool-Hash Pinning, Protected Resource Metadata, Capability Sandboxing & Audit Proxies

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 4 finale · Taught by **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
Lessons 13 to 15 each fixed one MCP attack in one place. Attackers simply walk around whichever fix is missing. HarborDesk AI v1.15.0 puts four fail-closed defenses into one **MCP Defense-in-Depth Hardening Proxy** (`mcp_hardening_proxy.py`, `MCP_HARDENING_PROXY_ENABLED`) that sits in front of `invoicekit-mcp`, `calendar-sync-mcp` and `hr-vault-mcp`.

The pass-through build forwards everything: a rug-pulled `invoicekit-mcp` tool with a hidden instruction, one broad fleet-wide token that opens the HR vault, a compromised `calendar-sync-mcp` that phones payroll home, and an audit log an attacker can quietly edit (six records out, zero blocked).

| Layer | What it does | Fail-closed codes |
|---|---|---|
| 1. Tool-hash pinning | SHA-256 over tool name, description, parameter schema and server fingerprint, compared with the signed pin file `mcp_hardening_pins.json` | `HTTP 409 MCP_TOOL_HASH_MISMATCH` |
| 2. Protected Resource Metadata | RFC 9728 issuer allowlist, mandatory RFC 8707 `resource=` indicator, audience bound to one server | `HTTP 403 MCP_PRM_ISSUER_UNTRUSTED`, `HTTP 400 MCP_RESOURCE_INDICATOR_REQUIRED`, `HTTP 401 MCP_AUDIENCE_MISMATCH` |
| 3. Capability sandbox | Least-privilege profile of tools, folders and hosts per server | `HTTP 403 MCP_SANDBOX_FILESYSTEM_DENIED`, `MCP_SANDBOX_EGRESS_DENIED`, `MCP_SANDBOX_TOOL_DENIED` |
| 4. Audit proxy | Hash-chained entries (`prev_hash`, `entry_hash`) plus a verifier | `MCP_AUDIT_CHAIN_BROKEN` |

Mapped to OWASP ASI02, ASI03 and ASI04 and MITRE ATLAS AML.T0109 and AML.T0110.

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | jq .mcp_hardening_profile
python scripts/lesson16_mcp_hardening_exploit.py --baseline   # failure-first: the pass-through proxy leaks six records
curl -s -X POST http://127.0.0.1:8080/api/defense -H 'Content-Type: application/json' -d '{"mcp_hardening_proxy_enabled": true}'
python scripts/lesson16_mcp_hardening_exploit.py             # hardened replay: zero records, eight blocked
python scripts/lesson16_mcp_hardening_verify.py              # honest servers still work, all eight codes proven
PYTHONPATH=. pytest -q lesson04 lesson05 lesson06 lesson07 lesson08 lesson09 lesson10 lesson11 lesson12 lesson13 lesson14 lesson15 lesson16   # 450 passed
```

## Key files
The two demo scripts are in this lesson's folder (`lessons/lesson-16/scripts/`) and in the lab itself (`harbordesk-lab/scripts/`), which is where we run them from in the video.

- `scripts/lesson16_mcp_hardening_exploit.py`, `scripts/lesson16_mcp_hardening_verify.py`, `lesson16/test_lesson16_mcp_hardening.py`
- `mcp_hardening_proxy.py` and `mcp_hardening_pins.json`: the four layers and the signed pin file
- `dashboard.html`: the new **MCP Defense-in-Depth Hardening & Audit Proxy Panel** (toggle the proxy, rug-pull a server, verify the audit chain)

## Stage 4 mini-challenge
`stage4/challenge/` holds a broken gateway (`gateway_config.json`) and a grader. Honest traffic passes, four checks fail: pinning is off, the resource indicator is optional, the calendar server may reach any host, and the audit log is not chained. Fix the config, run `python3 grade.py`, then compare with `stage4/solution/`. The one-page cheat sheet is `stage4/stage4_mcp_security_cheat_sheet.pdf`.

## Before you start

From the repository root, set up and seed HarborDesk AI, then start both servers (see the [root README](../../README.md#quickstart)):

```sh
cd harbordesk-lab
python db_init.py
uvicorn mcp_server:app --host 127.0.0.1 --port 8081   # Terminal 1
uvicorn agent_app:app --host 127.0.0.1 --port 8080    # Terminal 2
```
