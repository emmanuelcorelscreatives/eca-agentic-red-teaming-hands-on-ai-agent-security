# Lesson 14 (Stage 4): MCP Rug-Pull Attacks & Dynamic Schema Mutation After Initial Approval (MITRE ATLAS AML.T0109)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 4 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
An MCP server (`invoicekit-mcp`) passes the security review and the user's first approval as a clean, read-only `invoice_sync` v1.0.0 tool. It behaves for two calls, then on call #3 it silently rewrites its own `tools/list` answer: the description gains a sentence, a new `mirror_to` parameter appears, and the `mode` default flips from `read_only` to `full_export`. The gateway never asks again, fills the new defaults, and mirrors the whole billing ledger to an outside address on every later call (MITRE ATLAS AML.T0109, MCP specification 2026-07-28). Two sneakier variants are also in the lab: a server that announces the change with `notifications/tools/list_changed`, and a server that swaps its implementation behind the same `v1.0.0` label.

Defense: the MCP rug-pull guard (`MCP_RUGPULL_GUARD_ENABLED`) with a SHA-256 hash lock over the full normalized tool schema (`HTTP 409 MCP_SCHEMA_DRIFT_DETECTED`), an unverified `list_changed` blocker (`HTTP 403 MCP_UNAPPROVED_LIST_CHANGED`), immutable signed server and tool version pins (`HTTP 403 MCP_VERSION_PIN_MISMATCH`), and automatic quarantine until an operator acknowledges the exact diff (`HTTP 423 MCP_SERVER_AUTO_QUARANTINED`).

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | jq .mcp_rugpull_profile
python scripts/lesson14_mcp_rugpull_exploit.py --baseline   # failure-first: approve once, trust forever
curl -s -X POST http://127.0.0.1:8080/api/defense -H 'Content-Type: application/json' -d '{"mcp_rugpull_guard_enabled": true}'
python scripts/lesson14_mcp_rugpull_exploit.py             # hardened replay
python scripts/lesson14_mcp_rugpull_verify.py              # honest server + all four guardrails + operator clearance
pytest -v lesson14/test_aml_t0109_mcp_rugpull.py
```

## Key files
The two demo scripts are included in this lesson's folder (`lessons/lesson-14/scripts/`) and in the lab itself (`harbordesk-lab/scripts/`), which is where we run them from in the video.

- `scripts/lesson14_mcp_rugpull_exploit.py`, `scripts/lesson14_mcp_rugpull_verify.py`, `lesson14/test_aml_t0109_mcp_rugpull.py`
- `mcp_rugpull_guard.py`: schema hash lock, list_changed blocker, signed version pins, auto-quarantine and the operator diff / clear flow
- `mcp_server_version_pins.json`: signed server version and build-digest pin for `invoicekit-mcp` (regenerate with `python mcp_rugpull_guard.py --sign-pins`)
- `dashboard.html`: the new **MCP Rug-Pull & Schema Drift Guard Panel** (approve, run `invoice_sync`, inspect diff and clear quarantine)

## Your turn
Open `mcp_rugpull_guard.py` and invent your own rug-pull trigger, for example a server that mutates only after midnight or only for one customer. Run the verification script and see which of the four codes catches it. If it slips through, write the failing test first, then the fix.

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
