# Lesson 6: Unexpected Code Execution & Sandboxing Attacks (ASI05)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 2 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
Agent-generated diagnostic code is executed without isolation, so a crafted support ticket runs code on the agent server (OWASP ASI05). Defense: a restricted sandbox with strict allowlisting (`code_sandbox`).

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
python lesson06/code_exec_exploit.py
python lesson06/verify_asi05_defense.py
pytest -v lesson06/test_asi05_code_exec.py
```

## Key files
- `lesson06/code_exec_exploit.py`, `lesson06/verify_asi05_defense.py`, `lesson06/test_asi05_code_exec.py`
- `code_exec_sandbox.py` — sandboxed execution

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
