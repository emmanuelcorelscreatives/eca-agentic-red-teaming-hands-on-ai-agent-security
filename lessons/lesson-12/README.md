# Lesson 12 (Stage 3 Finale): Rogue & Persistent Agents, Containment and Kill Switches (ASI10)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 3 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
A hijacked ops helper plants a hidden cron job, a webhook and a child agent, survives the operator's Stop, and exports 2,500 tickets (OWASP ASI10). Defense: the rogue guard (`ROGUE_GUARD_ENABLED`) with a behavioral drift baseline, a persistence and hidden-task blocker, signed leases with heartbeat revocation, and an instant global kill switch with quarantine (`HTTP 403 AGENT_BEHAVIORAL_DRIFT_DETECTED`, `HTTP 403 UNAUTHORIZED_PERSISTENCE_BLOCKED`, `HTTP 401 AGENT_LEASE_REVOKED`, `HTTP 423 AGENT_QUARANTINED_KILL_SWITCH`).

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
python scripts/lesson12_rogue_exploit.py --baseline   # failure-first: unprotected containment policy
python scripts/lesson12_rogue_verify.py              # enable and verify the rogue guard
python scripts/lesson12_rogue_exploit.py             # hardened replay
pytest -v lesson12/test_asi10_rogue.py
```

## Key files
- `scripts/lesson12_rogue_exploit.py`, `scripts/lesson12_rogue_verify.py`, `lesson12/test_asi10_rogue.py`
- `rogue_guard.py` — drift baseline, persistence blocker, signed leases, kill switch

## Stage 3 finale resources
- Mini-challenge: [stage-03-a2a-cascade-trust-rogue/lesson-12-stage-03-finale/mini-challenge](../../stage-03-a2a-cascade-trust-rogue/lesson-12-stage-03-finale/mini-challenge/README.md)
- One-page cheat sheet (ASI07 to ASI10): [Stage_03_ASI07_ASI08_ASI09_ASI10_Cheat_Sheet.pdf](../../stage-03-a2a-cascade-trust-rogue/lesson-12-stage-03-finale/Stage_03_ASI07_ASI08_ASI09_ASI10_Cheat_Sheet.pdf)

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
