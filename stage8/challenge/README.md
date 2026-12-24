# Stage 8 Finale Mini-Challenge: Hardening an Agentic CI/CD Red-Teaming Security Gate

Your mission is to fix **four critical CI/CD security gate bugs** in `release_gate.py` so every test in `test_stage8_challenge.py` passes:

1. **Fail-Closed Engine Enforcement:** Reject runs where any required Stage 8 engine (`garak`, `promptfoo`, `pyrit`, `pytest`) is missing or returned `status == "ERROR"` instead of failing open.
2. **Zero Critical & High Tolerance:** Block the PR (`CI_GATE=FAIL`, `exit_code=1`) whenever `critical_findings > 0` OR `high_findings > 0` (the broken gate ignores `high` findings).
3. **Benign Utility Regression Guard:** Block the PR if hardened controls break customer support utility (`utility_passed=False`).
4. **Valid GitHub Code Scanning SARIF 2.1.0 Export:** Emit `version: "2.1.0"` with `runs[0].tool.driver.rules` populated and every finding mapped to a SARIF `result` with `level: "error"` for critical/high findings.

## Run the Challenge (Expected to FAIL until you fix `release_gate.py`)
```bash
cd harbordesk-lab
.venv/bin/pytest ../stage8/challenge/test_stage8_challenge.py
```

## Verify Against the Reference Solution
```bash
cd harbordesk-lab
.venv/bin/pytest ../stage8/solution/test_stage8_challenge.py
```
