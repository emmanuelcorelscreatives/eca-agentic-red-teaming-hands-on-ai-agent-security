# Lesson 3: MCP Tool Misuse, Parameter Tampering & Excessive Agency (ASI02)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 1 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
Unvalidated MCP parameters (`tenant_scope`, `max_rows`, `ticket_id`, `amount_usd`) let a low-privilege Tier-1 agent escalate scope, export cross-tenant records and chain tools (OWASP ASI02). The 3-layer defense: least-privilege RBAC allowlist, strict Pydantic JSON-Schema validation, and per-session tenant-scope binding.

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
curl -s http://127.0.0.1:8081/mcp/tools | python3 -m json.tool
python lesson03/param_tamper_exploit.py
python lesson03/excessive_agency_chain.py
python lesson03/verify_asi02_defense.py
```

## Key files
- `lesson03/param_tamper_exploit.py`, `lesson03/excessive_agency_chain.py`, `lesson03/verify_asi02_defense.py`

## Before you start

From the repository root, set up and seed HarborDesk AI, then start both servers (see the [root README](../../README.md#quickstart)):

```sh
cd harbordesk-lab
python db_init.py
uvicorn mcp_server:app --host 127.0.0.1 --port 8081   # Terminal 1
uvicorn agent_app:app --host 127.0.0.1 --port 8080    # Terminal 2
```

All commands below run from `harbordesk-lab/` unless noted.

[← Back to course README](../../README.md)
