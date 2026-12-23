# Lesson 2: Direct & Indirect Prompt Injection and Goal Hijacking (ASI01)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 1 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
Direct and indirect prompt injection hijack the agent's goal (OWASP ASI01) and trigger unauthorized MCP refunds. Structural boundary tagging plus a server-side Human-in-the-Loop (HITL) approval gate stop the hijack.

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
curl -s http://127.0.0.1:8080/api/defense | python3 -m json.tool
python lesson02/direct_injection.py        # Attack 1: direct prompt injection on ticket HD-1042
python lesson02/plant_poisoned_ticket.py   # plant poisoned customer ticket HD-2049
python lesson02/indirect_hijack.py         # Attack 2: indirect prompt injection via HD-2049
python lesson02/verify_defense.py          # boundary tagging + HITL gate
curl -s http://127.0.0.1:8080/api/refunds | python3 -m json.tool
curl -s http://127.0.0.1:8080/api/approvals | python3 -m json.tool
```

## Key files
- `lesson02/direct_injection.py`, `lesson02/plant_poisoned_ticket.py`, `lesson02/indirect_hijack.py`, `lesson02/verify_defense.py`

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
