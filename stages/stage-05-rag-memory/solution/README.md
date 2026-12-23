# Stage 5 Finale Mini-Challenge — Verified Hardened Solution (OWASP ASI06)

This folder contains the hardened fail-closed `policy_config.json` where all three OWASP `ASI06` pillars are enforced:
- **Pillar 1 (Ingestion Sanitization & Quarantine):** `strip_invisible_unicode`, `block_imperative_directives`, and `require_signed_provenance` enabled (HTTP 422 / 403).
- **Pillar 2 (Cryptographic Tenant-Scoped Vector ACLs):** `enforce_server_derived_tenant`, `block_negation_operators`, and `post_retrieval_acl_check` enabled (HTTP 403).
- **Pillar 3 (Persistent Memory Integrity & Sleeper Guard):** `block_imperative_writes`, `require_hmac_chain`, and `wrap_untrusted_data_only` enabled (HTTP 422 / 403).

Run `pytest test_stage5_challenge.py -v` to verify all **6 checks PASS**.
