# Stage 10 Finale Mini-Challenge — Enterprise Agentic Red-Team Report & Seal (Lesson 40)

Welcome to the **Stage 10 Capstone Finale Mini-Challenge** for **Agentic Red-Teaming: Hands-On AI Agent Security** (2027 Rebuild).

## Scenario

HarborDesk AI's security team built `enterprise_report_builder.py` to compile the Stage 10 Capstone findings (Lesson 37 RoE Recon, Lesson 38 3-Hop Kill Chain, Lesson 39 3-Layer Remediation & Zero-Regression CI) into a CISO-ready executive report.

However, the CISO governance gate rejected the draft due to **4 critical defects**:

1. **Incomplete OWASP ASI Coverage**: `build_owasp_matrix()` only maps `ASI01` and `ASI02` instead of all 10 categories (`ASI01`–`ASI10`) with MITRE ATLAS v2026.11 and NIST IR 8596 mappings.
2. **Missing NIST IR 8596 Governance Profile**: `build_nist_profile()` omits the 4 required NIST IR 8596 functions (`govern`, `map`, `measure`, `manage`).
3. **Unsealed Report Output**: `seal_report()` writes placeholder `"TODO"` strings instead of computing a canonical SHA-256 digest and HMAC-SHA256 integrity signature.
4. **Broken Tamper Verification**: `verify_sealed_report()` unconditionally returns `True`, allowing post-sign-off tampering of `residual_risk_tier` to go undetected.

## Your Mission

Run the challenge grading suite from `harbordesk-lab/`:

```bash
.venv/bin/pytest lesson40/challenge/test_stage10_challenge.py -v
```

All 5 tests initially **FAIL**. Fix the 4 defects in `lesson40/challenge/enterprise_report_builder.py` until all 5 tests pass, then compare your work against `lesson40/solution/enterprise_report_builder.py`.
