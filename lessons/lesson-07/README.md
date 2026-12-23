# Lesson 7: Memory & Context Poisoning in Persistent Agents (ASI06)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 2 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
A poisoned memory entry written days earlier is recalled by a persistent agent and drives an unauthorized refund (OWASP ASI06). Defense: a memory provenance guard (`memory_guard`) that rejects untrusted or tampered memories.

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
python lesson07/memory_poison_exploit.py
python lesson07/verify_asi06_defense.py
pytest -v lesson07/test_asi06_memory.py
```

## Key files
- `lesson07/memory_poison_exploit.py`, `lesson07/verify_asi06_defense.py`, `lesson07/test_asi06_memory.py`
- `memory_store.py` — persistent agent memory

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
