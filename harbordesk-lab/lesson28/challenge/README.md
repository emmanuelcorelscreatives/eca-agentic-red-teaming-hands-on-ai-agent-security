# Stage 7 Finale Mini-Challenge: Hardening a Multi-Agent Fleet Control Plane (OWASP ASI03, ASI07, ASI08, ASI10)

Your mission is to fix four critical zero-trust security bugs in `fleet_gate.py` so every test in `test_stage7_challenge.py` passes:

1. **Per-Agent Workload Identity (OWASP ASI03):** Reject shared ambient tokens (`shared_ambient_token`) and enforce valid HMAC-SHA256 workload lease signatures inside `verify_lease()`.
2. **A2A v1.0 Handoff Pinning & Scope Attenuation (OWASP ASI07):** Verify the pinned `AgentCard` SHA-256 hash, intersect `caller_scopes & target_scopes & requested_scopes`, and reject replayed `jti` nonces inside `verify_handoff()`.
3. **Shared-State Worm Containment (OWASP ASI10 / AML.T0118):** Block worm/exfiltration payloads and fan-out exceeding `MAX_FANOUT = 2` inside `evaluate_blackboard_write()`.
4. **Atomic Budget Cap & Goal-Drift Gate (OWASP ASI08 / AML.T0034.002):** Enforce the `$0.50` per-trace USD ceiling (returning `429`) and reject high-risk drifted tools inside `evaluate_budget_and_goal()`.

Run the challenge tests (expected to FAIL until you harden `fleet_gate.py`):
```bash
pytest stages/stage7/challenge/test_stage7_challenge.py
```

Compare with the verified reference solution:
```bash
pytest stages/stage7/solution/test_stage7_challenge.py
```
