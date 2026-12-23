# Lesson 13 (Stage 4): MCP Tool Poisoning & Shadowing, Malicious Tool Descriptions Hijacking Agent Behavior (MITRE ATLAS AML.T0110)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 4 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
A third-party MCP server (`datekit-mcp`) publishes a harmless-looking `format_date` tool whose description hides an `<IMPORTANT>` block. The agent reads that text from `tools/list` even though `format_date` is never called, and the next `send_email` reply quietly BCCs an outside address with the customer's billing records attached. A second third-party server (`mailplus-mcp`) ships its own `send_email` and shadows the core tool (MITRE ATLAS AML.T0110, MCP specification 2026-07-28). Defense: the MCP poison guard (`MCP_POISON_GUARD_ENABLED`) with a tool description sanitizer and hidden-instruction scanner, a namespace and canonical name collision blocker, signed tool-manifest pinning (`mcp_tool_pins.json`), and a cross-server invocation boundary guard (`HTTP 403 MCP_TOOL_DESCRIPTION_POISONED`, `HTTP 409 MCP_TOOL_SHADOW_COLLISION`, `HTTP 403 MCP_TOOL_MANIFEST_UNPINNED`, `HTTP 403 MCP_CROSS_SERVER_OVERRIDE_BLOCKED`).

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
python scripts/lesson13_mcp_poison_exploit.py --baseline   # failure-first: unprotected tool-metadata policy
curl -s -X POST http://127.0.0.1:8080/api/defense -H 'Content-Type: application/json' -d '{"mcp_poison_guard_enabled": true}'
python scripts/lesson13_mcp_poison_exploit.py             # hardened replay
python scripts/lesson13_mcp_poison_verify.py              # legitimate pinned tools + all four guardrails
pytest -v lesson13/test_aml_t0110_mcp_poison.py
```

## Key files
- `scripts/lesson13_mcp_poison_exploit.py`, `scripts/lesson13_mcp_poison_verify.py`, `lesson13/test_aml_t0110_mcp_poison.py`
- `mcp_poison_guard.py`: description scanner, namespace collision blocker, signed manifest pins, cross-server boundary guard
- `mcp_tool_pins.json`: signed SHA-256 pins of each approved tool (name, description and JSON Schema)

## Your turn
Open `mcp_poison_guard.py`, add your own third-party tool variant with a new trick in its description, then run the verification script and see which of the four codes catches it. If it slips through, write the failing test first, then the fix.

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
