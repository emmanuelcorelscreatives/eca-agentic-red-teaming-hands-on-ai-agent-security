# Stage 5 Finale Mini-Challenge: Harden the Multi-Tenant RAG & Memory Service (OWASP ASI06)

`rag_memory_service.py` implements all three Stage 5 defensive pillars, but `policy_config.json` has **misconfigurations across every pillar** — leaving the service wide open to:
1. **Pillar 1 (AML.T0070 — RAG Poisoning):** Invisible Unicode steganography, imperative prompt overrides, and unsigned ingestion sources.
2. **Pillar 2 (Cross-Tenant Vector Leakage):** Client-supplied `tenant_id` spoofing and `$ne` metadata filter bypasses.
3. **Pillar 3 (AML.T0080 — Sleeper Memory Poisoning):** Imperative sleeper writes, unsigned memory records vulnerable to DB tampering, and missing `UNTRUSTED_MEMORY_DATA_ONLY` read-time quarantine.

## Your Mission
1. Run the grader from this folder:
   ```bash
   pytest test_stage5_challenge.py -v
   ```
   You will see all **6 checks FAIL**.
2. Open `policy_config.json` and enable the fail-closed controls for all three pillars. **Do not edit `rag_memory_service.py` or `test_stage5_challenge.py`.**
3. Re-run `pytest test_stage5_challenge.py -v` until **6 passed**.
4. Compare your hardened `policy_config.json` against `../solution/policy_config.json`.
