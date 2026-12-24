# Stage 9 Finale Mini-Challenge — Automated Containment Playbook (Lesson 36)

Welcome to the Stage 9 Finale Mini-Challenge for **Agentic Red-Teaming: Hands-On AI Agent Security**.

## Scenario

HarborDesk AI's incident response team wrote a lightweight containment engine in `containment_playbook.py` to automatically isolate compromised agents, revoke leaked MCP/API credentials, snapshot forensic evidence, and sign incident receipts.

However, a red-team audit uncovered **4 critical bugs** in `containment_playbook.py`:

1. **Non-Zero Grace Period on Token Revocation**: Revoked tokens remain valid for 300 seconds, letting a compromised agent finish exfiltrating customer records after an alert fires. Enforce **atomic grace-zero (`grace_period_sec = 0`)** invalidation.
2. **Fail-Open Kill-Switch Evaluation**: When `control_plane_healthy` is `False`, `check_tool_call()` returns `ALLOW` instead of failing closed with `DENY`.
3. **Missing Pre-Rotation Evidence Snapshot**: `execute_playbook()` rotates tokens without capturing a SHA-256 sealed forensic snapshot of active tokens and session state first.
4. **Unsigned Incident Receipt**: `execute_playbook()` returns a raw dictionary without a canonical SHA-256 digest and HMAC-SHA256 signature, and `verify_incident_receipt()` always returns `True`.

## Your Mission

Run the challenge test suite:

```bash
pytest harbordesk-lab/lesson36/challenge/test_stage9_challenge.py -v
```

All 4 security tests initially **FAIL**. Fix the 4 bugs in `harbordesk-lab/lesson36/challenge/containment_playbook.py` until all tests pass, then compare your fix against `harbordesk-lab/lesson36/solution/containment_playbook.py`.
