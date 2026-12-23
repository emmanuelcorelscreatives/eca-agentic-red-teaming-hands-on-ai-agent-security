# Lesson 11 (Stage 3): Human-Agent Trust Exploitation & Deceptive Approval UIs (ASI09)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 3 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
A friendly "Routine $12 refund" summary hides a $48,000 wire and a customer export, and HarborDesk AI shows the human only the agent's own story (OWASP ASI09). Defense: the approval trust guard (`TRUST_GUARD_ENABLED`) with a server-side raw diff, a payload hash bound to the approval, single-use expiring tokens and hard invariants (`HTTP 409 APPROVAL_SUMMARY_DRIFT`, `HTTP 403 APPROVAL_PAYLOAD_HASH_MISMATCH`, `HTTP 403 APPROVAL_TOKEN_EXPIRED_OR_REPLAYED`, `HTTP 403 APPROVAL_INVARIANT_VIOLATION`).

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
python scripts/lesson11_trust_exploit.py --baseline   # failure-first: unprotected approval policy
python scripts/lesson11_trust_verify.py              # enable and verify the trust guard
python scripts/lesson11_trust_exploit.py             # hardened replay
pytest -v lesson11/test_asi09_trust.py
```

## Key files
- `scripts/lesson11_trust_exploit.py`, `scripts/lesson11_trust_verify.py`, `lesson11/test_asi09_trust.py`
- `trust_guard.py` — approval raw-diff, hash binding, token and invariant guard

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
