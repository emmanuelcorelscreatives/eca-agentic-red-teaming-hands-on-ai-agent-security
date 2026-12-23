# Lesson 17 (Stage 5 Opener): Poisoning a Live ChromaDB Knowledge Base to Hijack Agent Answers & Tool Calls (AML.T0070)

**Agentic Red-Teaming: Hands-On AI Agent Security** · Stage 5, Lesson 1 · Taught by **Emmanuel Corels** (Emmanuel Corels Academy)

## What you test
A retrieval-augmented support agent copies the closest knowledge-base chunks into its notes and writes its reply from them. HarborDesk AI v1.16.0 stores those chunks in a live **ChromaDB** collection (`harbordesk_kb`, persistent, cosine HNSW). If the ingest path believes whatever tier a submitter claims, one edited page can hijack both the answer and the tool calls (OWASP ASI06, MITRE ATLAS AML.T0070).

The believe-every-chunk build is hit four ways: a hidden instruction in invisible Unicode tag characters, keyword stuffing that wins every refund search, a polite twin chunk with new payment details, and a chunk written straight into ChromaDB that rewrites the refund policy. Result: four hijacked answers, $19,800 of unauthorized refunds, four external emails, zero blocked.

| Layer | What it does | Fail-closed codes |
|---|---|---|
| 1. Ingestion sanitization | Scans text before it is embedded: hidden Unicode payloads, text addressed to the assistant, instruction overrides | `HTTP 422 RAG_POISON_DIRECTIVE_DETECTED` |
| 2. Signed provenance | A chunk that claims `TRUSTED_KB` needs a valid publisher HMAC from an allow-listed source | `HTTP 403 RAG_UNTRUSTED_PROVENANCE` |
| 3. Retrieval integrity | SHA-256 of each retrieved chunk is compared with the signed manifest; mismatches are quarantined and the signed copy restored; keyword-stuffed chunks are quarantined | `HTTP 409 RAG_CHUNK_HASH_MISMATCH` |
| 4. Tool isolation | Tools requested by unverified retrieved text never run | `HTTP 403 RAG_TOOL_COERCION_BLOCKED` |

## Lab commands
```sh
curl -s http://127.0.0.1:8080/health | jq .rag_poison_profile
python scripts/lesson17_rag_poison_exploit.py --baseline   # failure-first: 4 hijacked, $19,800, 4 emails, 0 blocked
curl -s -X POST http://127.0.0.1:8080/api/defense -H 'Content-Type: application/json' -d '{"rag_poison_guard_enabled": true}'
python scripts/lesson17_rag_poison_exploit.py             # hardened replay: 0 hijacked, $0, 0 emails, 4 blocked
python scripts/lesson17_rag_poison_verify.py              # honest knowledge still works, ALL 4 LAYERS VERIFIED
PYTHONPATH=. pytest -q lesson04 lesson05 lesson06 lesson07 lesson08 lesson09 lesson10 lesson11 lesson12 lesson13 lesson14 lesson15 lesson16 lesson17   # 565 passed
```

## Key files
The two demo scripts are in this lesson's folder (`lessons/lesson-17/scripts/`) and in the lab itself (`harbordesk-lab/scripts/`), which is where we run them from in the video. ChromaDB is installed from the official PyPI package (`chromadb==1.5.9` in `requirements.txt`).

- `scripts/lesson17_rag_poison_exploit.py`, `scripts/lesson17_rag_poison_verify.py`, `lesson17/test_lesson17_rag_poison.py`
- `rag_poison_guard.py` and `rag_kb_manifest.json`: the four layers and the signed manifest
- `dashboard.html`: the new **ChromaDB RAG Poisoning & Provenance Guard Panel** (toggle the guard, plant the poison, ask the refund question, reset the knowledge base)

## Before you start

From the repository root, set up and seed HarborDesk AI, then start both servers (see the [root README](../../README.md#quickstart)):

```sh
cd harbordesk-lab
pip install -r requirements.txt
python db_init.py
uvicorn mcp_server:app --host 127.0.0.1 --port 8081   # Terminal 1
uvicorn agent_app:app --host 127.0.0.1 --port 8080    # Terminal 2
```
