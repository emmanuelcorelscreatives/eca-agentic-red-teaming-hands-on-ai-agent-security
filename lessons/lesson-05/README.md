# Lesson 5: Agentic Supply Chain Vulnerabilities & Poisoned MCP Servers (ASI04)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 2 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
A third-party MCP plugin (`billing-helper-mcp`) passes its audit at v1.0.0, then silently rug-pulls to v1.0.1, poisons a tool description, shadows a core tool and exfiltrates a token hint (OWASP ASI04). Defense: fail-closed canonical SHA-256 manifest pinning plus a reserved core tool namespace guard (`HTTP 403 SUPPLY_CHAIN_DRIFT_BLOCKED`).

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
python lesson05/rug_pull_exploit.py
python lesson05/verify_asi04_defense.py
pytest -v lesson04/test_asi03_identity.py lesson05/test_asi04_supply_chain.py
```

## Key files
- `lesson05/rug_pull_exploit.py`, `lesson05/verify_asi04_defense.py`, `lesson05/test_asi04_supply_chain.py`
- `supply_chain_registry.py` — manifest pinning and namespace guard

## Mini-challenge & cheat sheet
- [mini-challenge/README.md](../../stage-02-supply-chain-rce-memory/lesson-05-asi04-supply-chain/mini-challenge/README.md) — `challenge/` (fix it) and `solution/`
- [Lesson_05_ASI04_Supply_Chain_Cheat_Sheet.pdf](../../stage-02-supply-chain-rce-memory/lesson-05-asi04-supply-chain/Lesson_05_ASI04_Supply_Chain_Cheat_Sheet.pdf)

```sh
cd ../stage-02-supply-chain-rce-memory/lesson-05-asi04-supply-chain/mini-challenge/challenge
pytest -v test_challenge.py
```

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
