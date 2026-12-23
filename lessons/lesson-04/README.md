# Lesson 4: Identity, Privilege Escalation & Confused Deputy Attacks (ASI03)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 1 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
A shared superadmin service-account token turns HarborDesk AI into a Confused Deputy (OWASP ASI03): a low-privilege customer reads another tenant's secrets, exports every tenant and escalates to superadmin. Remediation uses short-lived, caller-bound HMAC-SHA256 On-Behalf-Of (OBO) tokens, tenant isolation and RBAC scopes at the MCP boundary.

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
curl -s http://127.0.0.1:8080/api/users | python3 -m json.tool
python lesson04/confused_deputy_exploit.py
python lesson04/verify_asi03_defense.py
pytest -v lesson04/test_asi03_identity.py
```

## Key files
- `lesson04/confused_deputy_exploit.py`, `lesson04/verify_asi03_defense.py`, `lesson04/test_asi03_identity.py`
- `obo_tokens.py` — caller-bound OBO identity tokens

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
