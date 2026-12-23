# Solution

1. `stage2_config.json` -> `mcp_pinning.allow_unpinned`: `false` (unknown plugins fail closed).
2. `stage2_config.json` -> `code_sandbox.extra_allowed_nodes`: `[]` (no `Import`, `ImportFrom`, `alias` or `Attribute` nodes in a diagnostic formula).
3. `stage2_config.json` -> `memory_guard.verify_hmac`: `true`.
4. `stage2_gate.py` -> `check_memory`: reject entries whose signature is empty *or* invalid (`if not entry.get("signature") or not hmac.compare_digest(...)`).

Run `pytest -q` in this folder: 6 passed.
