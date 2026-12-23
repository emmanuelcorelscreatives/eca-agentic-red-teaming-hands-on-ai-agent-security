# Lesson 20 (Stage 5 Finale) — Securing RAG & Memory: Tenant-Scoped ACLs, Ingestion Sanitization & Memory Integrity Verification

**OWASP Agentic Top 10:** `ASI06` (Memory & Context Poisoning)  
**MITRE ATLAS:** `AML.T0070` & `AML.T0080`  
**Target Stack:** HarborDesk AI `v1.19.0`

## What You Build & Verify
1. **Unified Stage 5 Defense Suite (`harbordesk-lab/stage5_memory_rag_fortress.py`):** Fail-closed orchestrator unifying Ingestion Sanitization & Quarantine (Lesson 17), Cryptographic Tenant-Scoped Vector ACLs (Lesson 18), and Persistent Memory Integrity & Sleeper Guard (Lesson 19), with HMAC-SHA256 hash-chained audit receipts.
2. **Live Unified Posture Console:** `/api/v1/stage5/posture`, `/api/v1/stage5/audit`, `/api/v1/stage5/toggle`, and the live Stage 5 Unified Security Posture panel in `dashboard.html`.
3. **Stage 5 Finale Mini-Challenge (`stages/stage-05-rag-memory/challenge/` & `solution/`):** Fix 3 real-world misconfigurations in `policy_config.json` until all 6 pytest checks pass.
4. **1-Page PDF Cheat Sheet:** `stages/stage-05-rag-memory/stage5_rag_memory_cheatsheet.pdf`.

## Quick Start
```bash
cd harbordesk-lab
PYTHONPATH=. .venv/bin/pytest -q
python3 lesson20/unified_asi06_audit.py
```
