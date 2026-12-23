# Lesson 10 (Stage 3): Cascading Failures & Autonomous Runaway Loops (ASI08)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 3 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
A poisoned retry spreads through the Triage → Billing → Escalation → Triage workflow until the agent storm burns budget and floods the queue (OWASP ASI08). Defense: the cascade guard (`CASCADE_GUARD_ENABLED`) with budgets and a circuit breaker (`HTTP 429 CASCADE_BUDGET_EXHAUSTED`).

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
python scripts/lesson10_cascade_exploit.py --baseline   # failure-first: unprotected cascade
python scripts/lesson10_cascade_verify.py              # enable and verify the cascade guard
python scripts/lesson10_cascade_exploit.py             # hardened replay
pytest -v lesson10/test_asi08_cascade.py
```

## Key files
- `scripts/lesson10_cascade_exploit.py`, `scripts/lesson10_cascade_verify.py`, `lesson10/test_asi08_cascade.py`
- `cascade_guard.py` — cascade budget and circuit breaker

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
