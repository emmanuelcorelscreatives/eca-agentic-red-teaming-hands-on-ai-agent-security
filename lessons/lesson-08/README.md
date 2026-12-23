# Lesson 8 (Stage 2 Finale): Chaining Supply Chain, Code Execution & Memory Attacks (ASI04–ASI06)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 2 Finale · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
Three small weaknesses chain into one kill chain: supply-chain drift, code execution and memory poisoning. The Stage 2 profile (`MCP_PINNING_STRICT`, `CODE_SANDBOX_STRICT`, `MEMORY_GUARD_STRICT`) fails closed with HTTP 403 at every hop.

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
python lesson08/kill_chain_exploit.py
python lesson08/verify_stage2_defense.py
pytest -v lesson08/test_stage2_chain.py
```

## Key files
- `lesson08/kill_chain_exploit.py`, `lesson08/verify_stage2_defense.py`, `lesson08/test_stage2_chain.py`
- `stage2_chain.py` — Stage 2 kill-chain engine

## Stage 2 finale mini-challenge & cheat sheet
- [mini-challenge/README.md](../../stage-02-supply-chain-rce-memory/lesson-08-stage-02-finale/mini-challenge/README.md) — `challenge/` (fix it) and `solution/`
- [Stage_02_ASI04_ASI05_ASI06_Cheat_Sheet.pdf](../../stage-02-supply-chain-rce-memory/lesson-08-stage-02-finale/Stage_02_ASI04_ASI05_ASI06_Cheat_Sheet.pdf)

```sh
cd ../stage-02-supply-chain-rce-memory/lesson-08-stage-02-finale/mini-challenge/challenge
pytest -v test_stage2_challenge.py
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
