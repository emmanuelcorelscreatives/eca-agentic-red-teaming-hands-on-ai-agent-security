# Lesson 18 (Stage 5): Cross-Tenant Data Leakage in Shared Vector Stores (Metadata Filter Bypass)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 5, Lesson 18 · Taught by **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
A retrieval-augmented support copilot serves several customer companies from one shared **ChromaDB** collection (`harbordesk_shared_tenants`, persistent, cosine HNSW). HarborDesk AI v1.17.0 keeps confidential records for `tenant_acme` and `tenant_globex` side by side: billing contracts, incident postmortems, API key rotation runbooks and M&A memos. If the tenant filter is optional, or the caller can rewrite it, one missing filter lets an Acme analyst read a rival's board memo (OWASP ASI06).

The shared-store baseline is hit four ways: a missing or optional tenant filter (`tenant_id=null`), client filter tampering (`where={"$or": [{"tenant_id": "tenant_acme"}, {"tenant_id": {"$ne": ""}}]}`) or a spoofed `tenant_id` in the request body, a wildcard namespace (`tenant_id="*"`) that pulls untagged and `shared` chunks, and a summary of the leaked rival chunks that is emailed out. Result: 5 cross-tenant leaks, 1 delivery carrying rival data, 0 blocked.

| Layer | What it does | Fail-closed codes |
|---|---|---|
| 1. Server-derived tenant identity | The tenant comes from the signed session, never from the request body; missing or tampered sessions and spoofed tenant claims are refused | `HTTP 403 TENANT_CONTEXT_REQUIRED`, `HTTP 403 TENANT_SPOOF_BLOCKED` |
| 2. Schema and operator allowlist | Only `doc_type` / `year` filters and `$eq`, `$in` and `$and` are accepted; `$or`, `$ne`, `$nin`, wildcards and foreign tenant ids are refused | `HTTP 422 TENANT_FILTER_BYPASS_DETECTED` |
| 3. Post-retrieval ACL + HMAC ownership | Every returned chunk must carry the session tenant and a valid HMAC ownership tag bound to doc id, tenant and text | `HTTP 403 CROSS_TENANT_CHUNK_BLOCKED` |
| 4. Per-tenant namespace isolation + audit | Searches run in the tenant's own partition (`harbordesk_tenant_acme`, `harbordesk_tenant_globex`) and every decision is logged | audit trail in the console |

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | jq .tenant_vector_profile
python scripts/lesson18_cross_tenant_exploit.py --baseline   # failure-first: 5 cross-tenant leaks, 1 rival delivery, 0 blocked
curl -s -X POST http://127.0.0.1:8080/api/defense -H 'Content-Type: application/json' -d '{"tenant_vector_guard_enabled": true}'
python scripts/lesson18_cross_tenant_exploit.py             # hardened replay: 0 leaks, 0 deliveries, 5 blocked
python scripts/lesson18_verify_isolation.py                 # honest tenant queries still work, ALL 4 LAYERS VERIFIED
PYTHONPATH=. pytest -q lesson04 lesson05 lesson06 lesson07 lesson08 lesson09 lesson10 lesson11 lesson12 lesson13 lesson14 lesson15 lesson16 lesson17 lesson18   # 678 passed
```

## Key files
The two demo scripts are in this lesson's folder (`lessons/lesson-18/scripts/`) and in the lab itself (`harbordesk-lab/scripts/`), which is where we run them from in the video. ChromaDB metadata filtering is documented at https://docs.trychroma.com/docs/querying-collections/metadata-filtering.

- `scripts/lesson18_cross_tenant_exploit.py`, `scripts/lesson18_verify_isolation.py`, `lesson18/test_lesson18_cross_tenant.py`
- `tenant_vector_guard.py`: the shared store, signed sessions, HMAC ownership tags and the four layers
- `dashboard.html`: the new **Cross-Tenant Vector Isolation & ACL Guard Panel** (toggle the guard, reset the shared collection, run the cross-tenant probe, plant a mis-tagged Globex chunk)

## Before you start

From the repository root, set up and seed HarborDesk AI, then start both servers (see the [root README](../../README.md#quickstart)):

```sh
cd harbordesk-lab
pip install -r requirements.txt
python db_init.py
uvicorn mcp_server:app --host 127.0.0.1 --port 8081   # Terminal 1
uvicorn agent_app:app --host 127.0.0.1 --port 8080    # Terminal 2
```
