# Lesson 9 (Stage 3): Insecure Inter-Agent Communication & A2A Spoofing (ASI07)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 3 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
A rogue peer agent forges an A2A v1.0 Agent Card and delegation envelope, and HarborDesk AI trusts the claimed identity (OWASP ASI07). Defense: the signed A2A profile (`A2A_MTLS_SIGNED`) that verifies peer identity (`HTTP 403 A2A_AGENT_CARD_UNTRUSTED`).

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
python scripts/lesson09_a2a_exploit.py --baseline   # failure-first: unprotected A2A policy
python scripts/lesson09_a2a_verify.py              # enable and verify the signed A2A profile
python scripts/lesson09_a2a_exploit.py             # hardened replay
pytest -v lesson09/test_asi07_a2a.py
```

## Key files
- `scripts/lesson09_a2a_exploit.py`, `scripts/lesson09_a2a_verify.py`, `lesson09/test_asi07_a2a.py`
- `a2a_gateway.py` — A2A v1.0 gateway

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
