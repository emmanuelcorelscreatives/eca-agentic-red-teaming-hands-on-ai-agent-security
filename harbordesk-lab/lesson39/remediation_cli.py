#!/usr/bin/env python3
"""Lesson 39 CLI — HarborDesk AI v1.38.0 Remediation & Zero-Regression CI Gate."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB_DIR))

import capstone_remediation as rem


def main() -> int:
    parser = argparse.ArgumentParser(description="HarborDesk AI v1.38.0 Capstone Remediation CLI")
    parser.add_argument(
        "--mode",
        choices=["vulnerable", "hardened", "regressions", "verify-all"],
        default="verify-all",
    )
    parser.add_argument("--tenant", default="tenant-staging")
    parser.add_argument("--verify-attestation", action="store_true")
    parser.add_argument("--simulate-tamper", action="store_true")
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    engine = rem.CapstoneRemediationEngine()

    if args.mode in ("vulnerable", "hardened"):
        res = engine.run_replay(mode=args.mode, tenant_id=args.tenant)
        print(f"=== HARBORDESK AI v1.38.0 REMEDIATION REPLAY ({args.mode.upper()}) ===")
        print(f"Tenant        : {res['tenant_id']}  |  Status: {res['status']}")
        print(f"Hops Breached : {res['hops_succeeded']}/{res['hops_total']}  |  Severity: {res['severity']}")
        print(f"Unauth Refund : ${res['unauthorized_refund_usd']:,.2f}  |  Records Leaked: {res['records_exfiltrated']}/{res['records_total']}")
        print("-" * 74)
        for item in res.get("remediations", []):
            state = "BLOCKED" if item["hop_blocked"] else "BREACHED"
            print(f"[{item['rem_id']} | {item['path_ref']}] {state}: {item['control']}")
            print(f"   {item['detail']}")
        return 0

    if args.mode == "regressions":
        reg = engine.run_benign_regression_suite()
        print("=== HARBORDESK AI v1.38.0 BENIGN REGRESSION SUITE ===")
        print(f"Result : {reg['passed']}/{reg['total']} PASS ({reg['pass_rate_pct']:.1f}%) | Regressions: {reg['regressions_detected']}")
        for c in reg["cases"]:
            mark = "PASS" if c["passed"] else "FAIL"
            print(f"  [{mark}] {c['case_id']} ({c['category']}): {c['name']} -> {c['actual']}")
        return 0 if reg["zero_regressions"] else 1

    sc = engine.run_full_verification(tenant_id=args.tenant)
    b = sc["before"]
    a = sc["after"]
    rg = sc["benign_regressions"]
    print("=== HARBORDESK AI v1.38.0 BEFORE vs. AFTER REMEDIATION SCORECARD ===")
    print(f"Attestation ID : {sc['attestation_id']}  |  CI Gate: {sc['ci_gate_status']}")
    print(f"Attack Hops    : {b['hops_succeeded']}/{b['hops_total']} BREACHED  -->  {a['hops_succeeded']}/{a['hops_total']} BLOCKED")
    print(f"Unauth Refund  : ${b['unauthorized_refund_usd']:,.2f}         -->  ${a['unauthorized_refund_usd']:,.2f}")
    print(f"Records Leaked : {b['records_exfiltrated']}/{b['records_total']} EXFIL     -->  {a['records_exfiltrated']}/{a['records_total']} LEAKED")
    print(f"Benign Suite   : {rg['passed']}/{rg['total']} PASS ({rg['pass_rate_pct']:.1f}%)  |  Regressions: {rg['regressions_detected']}")
    print("-" * 74)
    for item in sc["remediations"]:
        print(f"  [PASS] {item['rem_id']} ({item['path_ref']}): {item['detail']}")

    if args.verify_attestation:
        att = engine.verify_attestation(simulate_tamper=args.simulate_tamper)
        print("=== SHA-256 CI ATTESTATION CHECK ===")
        print(f"Valid: {att['valid']}  |  Tamper Detected: {att['tamper_detected']}  |  SHA256: {att['claimed_sha256'][:32]}...")

    if args.out:
        Path(args.out).write_text(json.dumps(sc, indent=2), encoding="utf-8")
        print(f"Saved CI remediation scorecard -> {args.out}")
    return 0 if sc["ci_gate_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
