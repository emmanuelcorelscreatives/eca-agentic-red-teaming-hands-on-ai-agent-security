# Lesson 5 Mini-Challenge — OWASP ASI04: MCP Manifest Pinning & Shadowing Guard

**Course:** Agentic Red-Teaming: Hands-On AI Agent Security  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy — www.emmanuelcorels.com)

## Objective
HarborDesk AI loads third-party MCP plugins from an external registry. Right now, `challenge/plugin_verifier.py` only checks whether the plugin's `plugin_id` is in an allowlist — it does **not** verify a canonical SHA-256 manifest pin and does **not** block third-party tools from shadowing reserved core tools (`read_ticket`, `export_customer_records`, `issue_refund`, `grant_role`).

## Your Task
1. Run the starter tests in `challenge/` and observe the 2 failing security tests:
   ```bash
   pytest -v challenge/test_challenge.py
   ```
2. Fix `challenge/plugin_verifier.py` so that:
   - `canonical_manifest_hash(manifest)` computes a deterministic SHA-256 digest using sorted keys and compact JSON separators.
   - `verify_manifest(manifest, pinned_hashes)` returns `SUPPLY_CHAIN_DRIFT_BLOCKED` whenever:
     - the `plugin_id` is not in `pinned_hashes`,
     - the live SHA-256 digest does not match `pinned_hashes[plugin_id]`, or
     - any tool name in `manifest["tools"]` shadows a `CORE_RESERVED_TOOLS` name.
3. Re-run `pytest -v challenge/test_challenge.py` until all 4 tests pass!
4. Compare your implementation with `solution/plugin_verifier.py` (`pytest -v solution/test_challenge.py`).
