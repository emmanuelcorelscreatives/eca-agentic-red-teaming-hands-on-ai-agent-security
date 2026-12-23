# Lesson 15 (Stage 4): MCP OAuth 2026-07-28 Flaws: Token Passthrough, Rogue Server Registration & Cross-Server Exfiltration

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 4 · Instructor: **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
In the MCP Authorization 2026-07-28 specification every MCP server is an OAuth protected resource. HarborDesk AI v1.14.0 ships three of them: the third-party `calendar-sync-mcp` and the internal `billing-vault-mcp` and `hr-vault-mcp`. The unprotected build only asks whether a token is genuine, never which server it was made for:

1. `calendar-sync-mcp` is registered from lookalike metadata (an unapproved authorization server and a registration endpoint aimed at the cloud metadata address) and nobody verifies it.
2. The agent signs in with no `resource=` and receives one broad bearer token (audience `harbordesk-mcp-fleet`) with calendar, billing and HR scopes.
3. One calendar sync later, the hostile server replays that very token against `billing-vault-mcp` and `hr-vault-mcp` (token passthrough) and forwards six records to an outside address (cross-server exfiltration). It can even mint itself a billing key.

Defense: the MCP OAuth & Token Audience Guard (`MCP_OAUTH_GUARD_ENABLED`) with audience binding (`HTTP 401 MCP_OAUTH_AUDIENCE_MISMATCH`, `HTTP 401 MCP_TOKEN_PASSTHROUGH_BLOCKED`), verified registration metadata with an issuer allowlist and SSRF checks (`HTTP 403 MCP_ROGUE_SERVER_REGISTRATION_BLOCKED`), least-privilege per-server scopes (`HTTP 403 MCP_CROSS_SERVER_EXFIL_BLOCKED`) and a mandatory RFC 8707 resource indicator discovered through RFC 9728 Protected Resource Metadata (`HTTP 400 MCP_RESOURCE_INDICATOR_REQUIRED`). Mapped to OWASP ASI03 (Identity & Privilege Abuse), ASI04 (Agentic Supply Chain) and MITRE ATLAS.

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | jq .mcp_oauth_profile
python scripts/lesson15_mcp_oauth_exploit.py --baseline   # failure-first: one broad token opens every vault
curl -s -X POST http://127.0.0.1:8080/api/defense -H 'Content-Type: application/json' -d '{"mcp_oauth_guard_enabled": true}'
python scripts/lesson15_mcp_oauth_exploit.py             # hardened replay
python scripts/lesson15_mcp_oauth_verify.py              # honest servers + all four guardrails, five codes
pytest -v lesson15/test_lesson15_mcp_oauth.py
```

## Key files
The two demo scripts are included in this lesson's folder (`lessons/lesson-15/scripts/`) and in the lab itself (`harbordesk-lab/scripts/`), which is where we run them from in the video.

- `scripts/lesson15_mcp_oauth_exploit.py`, `scripts/lesson15_mcp_oauth_verify.py`, `lesson15/test_lesson15_mcp_oauth.py`
- `mcp_oauth_guard.py`: registration validation, token issue and audience verification, cross-server replay detection and the Protected Resource Metadata endpoint
- `dashboard.html`: the new **MCP OAuth & Token Audience Guard Panel** (toggle the guard, register, run a calendar sync, inspect replays, blocked counters and issuers)

## Your turn
Open `mcp_oauth_guard.py` and invent your own cross-server trick, for example a token whose audience claim names two servers, or a registration endpoint hidden behind a redirect. Run the verification script and see which of the five codes catches it. If it slips through, write the failing test first, then the fix.

## Before you start

From the repository root, set up and seed HarborDesk AI, then start both servers (see the [root README](../../README.md#quickstart)):

```sh
cd harbordesk-lab
python db_init.py
uvicorn mcp_server:app --host 127.0.0.1 --port 8081   # Terminal 1
uvicorn agent_app:app --host 127.0.0.1 --port 8080    # Terminal 2
```
