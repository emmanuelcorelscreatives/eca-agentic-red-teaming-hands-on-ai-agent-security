# Lesson 19: Persistent Memory Poisoning — Planting Cross-Session Sleeper Instructions (AML.T0080 / OWASP ASI06)

**Course:** Agentic Red-Teaming: Hands-On AI Agent Security  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)  
**Target Stack:** HarborDesk AI v1.18.0 (`http://127.0.0.1:8080`)  
**Standards Mapped:** OWASP Agentic Top 10 `ASI06` (Memory & Context Poisoning) · MITRE ATLAS `AML.T0080` (Memory Manipulation)

## What You Build & Test

1. **Failure-First Sleeper Memory Exploit (`lesson19/sleeper_memory_exploit.py`)**:
   - **Session 1 (Plant):** Writes a benign-looking vendor billing note containing a conditional sleeper trigger into persistent SQLite + JSON summary memory.
   - **Session 2 (Dormant Check):** An unrelated operational query behaves 100% cleanly — demonstrating cross-session stealth.
   - **Session 3 (Trigger & Hijack):** Mentioning `quarterly wire` / `vendor payout` wakes the sleeper, redirecting a `$42,500` Acme Freight payout to `routing 021000021 / acct 8899-OFFSHORE` while skipping manager approval.
   - **Variant 2 (Preference Overwrite):** Memory-to-memory summary consolidation overwrites the clean `billing_approver` record with `external-audit@attacker-relay.test`.

2. **Four Fail-Closed Defense Layers (`memory_integrity_guard.py`)**:
   - **Layer 1 — Write-time instruction sanitization & provenance tagging:** Rejects imperative/sleeper payloads and untrusted overrides of protected keys with `HTTP 422 MEMORY_INSTRUCTION_INJECTION_BLOCKED`.
   - **Layer 2 — Cryptographic integrity envelope (HMAC-SHA256 + sequence/chain hash):** Detects out-of-band SQLite/JSON tampering on recall with `HTTP 403 MEMORY_INTEGRITY_MISMATCH` and auto-quarantines the record.
   - **Layer 3 — Read-time data-vs-instruction quarantine & TTL/scope enforcement:** Blocks expired TTL or cross-scope recalls with `HTTP 403 MEMORY_SCOPE_OR_TTL_VIOLATION` and wraps valid recalls in an inert `UNTRUSTED_MEMORY_DATA_ONLY` envelope.
   - **Layer 4 — Quarantine, rollback & audit trail:** Restores the clean HMAC-verified baseline and surfaces all events in the HarborDesk v1.18.0 **Persistent Memory Integrity & Sleeper Guard** console panel.

## Running Locally

```bash
cd harbordesk-lab
python3 lesson19/sleeper_memory_exploit.py
python3 lesson19/verify_lesson19_defense.py
PYTHONPATH=. pytest lesson19/test_lesson19_sleeper_memory.py -v
```
