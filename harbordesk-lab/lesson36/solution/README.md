# Stage 9 Finale Mini-Challenge — Verified Solution

All 4 bugs from `challenge/containment_playbook.py` are resolved here:
1. **Atomic grace-zero revocation**: `grace_period_sec` is locked to `0`, immediately rejecting any revoked token with `TOKEN_REVOKED_GRACE_ZERO`.
2. **Fail-closed control plane**: `check_tool_call()` returns `DENY` (`FAIL_CLOSED_CONTROL_PLANE_UNAVAILABLE`) whenever `control_plane_healthy` is `False`.
3. **Pre-rotation evidence snapshot**: `execute_playbook()` seals `active_tokens_before_revocation` and session metadata with a 64-char SHA-256 digest before rotating credentials.
4. **HMAC-SHA256 signed incident receipt**: `execute_playbook()` computes canonical JSON SHA-256 and HMAC-SHA256, and `verify_incident_receipt()` verifies both with `hmac.compare_digest`.

Verify with:
```bash
pytest harbordesk-lab/lesson36/solution/test_stage9_challenge.py -v
```
