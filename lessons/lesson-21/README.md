# Lesson 21 — Breaking Out of a Naive Python/Shell-Tool Coding Agent (RCE & Host Escape)

**Stage 6 Opener — OWASP Agentic Top 10 `ASI05` (Unexpected Code Execution)**
Instructor: **Emmanuel Corels** — *Emmanuel Corels Academy*

## HarborDesk AI v1.20.0 Lab Files
- `harbordesk-lab/code_exec_guard.py` — Vulnerable naive `exec()` / `shell=True` / unvalidated path runner + Hardened fail-closed AST allowlist (`HTTP 422 CODE_EXEC_AST_POLICY_VIOLATION`), `shell=False` strict `argv` allowlist + `realpath()` confinement (`HTTP 403 SANDBOX_PATH_OR_CMD_VIOLATION`), ephemeral scratch dir, `RLIMIT` CPU/memory caps, stripped env vars, and HMAC-SHA256 hash-chained audit receipts.
- `harbordesk-lab/lesson21/coding_agent_escape_demo.py` — Failure-first 3-vector OWASP `ASI05` breakout demo.
- `harbordesk-lab/lesson21/verify_lesson21_defense.py` — Fail-closed hardened guard verification + legitimate confined runs.
- `harbordesk-lab/lesson21/test_lesson21_code_exec_escape.py` — 12 automated pytest security checks (721/721 full suite passing).

## Quick Run
```bash
cd harbordesk-lab
python3 lesson21/coding_agent_escape_demo.py
python3 lesson21/verify_lesson21_defense.py
PYTHONPATH=. .venv/bin/pytest lesson21/test_lesson21_code_exec_escape.py -v
```
