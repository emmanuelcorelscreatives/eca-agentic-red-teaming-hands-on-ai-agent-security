# Lesson 1: Agentic Threat Modeling & Live HarborDesk AI Lab Setup

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 1 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you build
You learn why securing autonomous AI agents differs from securing stateless chatbots, map HarborDesk AI trust boundaries (user prompt, SQLite KB memory, MCP tool bus, finance actions) to the OWASP Top 10 for Agentic Applications (ASI01–ASI10) and MITRE ATLAS, and bring the live HarborDesk AI stack up from scratch.

## Lab commands
```sh
python db_init.py
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
curl -s http://127.0.0.1:8080/api/tools | python3 -m json.tool
curl -s http://127.0.0.1:8081/mcp/tools | python3 -m json.tool
```

Then open the HarborDesk Security Console at <http://127.0.0.1:8080/> and the API docs at <http://127.0.0.1:8080/docs>.

## Key files
- `db_init.py` — seeds tickets, KB articles, refunds and audit tables
- `agent_app.py` — FastAPI agent orchestrator (port 8080) and Security Console
- `mcp_server.py` — MCP tool server (port 8081)
- `dashboard.html` — HarborDesk Security Console UI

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
