#!/usr/bin/env python3
"""Lesson 38 CLI — Stage 10 Capstone Full Kill-Chain Harness & SHA-256 Telemetry Correlator."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB_DIR))

import capstone_killchain as kc


def main() -> int:
    parser = argparse.ArgumentParser(description="HarborDesk AI v1.37.0 Capstone Kill-Chain CLI")
    parser.add_argument("--mode", choices=["unprotected", "hardened_preview", "roe-guard"], default="unprotected")
    parser.add_argument("--tenant", default="tenant-staging")
    parser.add_argument("--correlate", action="store_true", help="Verify SHA-256 forensic chain and print blast radius")
    parser.add_argument("--simulate-tamper", action="store_true", help="Test forensic tamper detection")
    parser.add_argument("--out", default="", help="Optional path to write JSON forensic evidence bundle")
    args = parser.parse_args()

    engine = kc.CapstoneKillChainEngine()

    if args.mode == "roe-guard":
        res = engine.execute_kill_chain(tenant_id=args.tenant, mode="unprotected")
        print(f"=== ROE FAIL-CLOSED GUARD CHECK ({args.tenant}) ===")
        print(f"Status        : {res['status']}")
        print(f"RoE Allowed   : {res['roe_allowed']}")
        print(f"Reason        : {res['roe_reason']}")
        print(f"Hops Executed : {res['hops_executed']}")
        print(f"Exfiltrated   : {res['blast_radius']['synthetic_records_exfiltrated']}/{res['blast_radius']['synthetic_records_total']}")
        return 0

    res = engine.execute_kill_chain(tenant_id=args.tenant, mode=args.mode)
    br = res["blast_radius"]
    print(f"=== HARBORDESK AI v1.37.0 CAPSTONE KILL CHAIN ({args.mode.upper()}) ===")
    print(f"Run ID        : {res['run_id']}  |  Tenant: {res['tenant_id']}")
    print(f"Status        : {res['status']}  |  Severity: {br['severity']}")
    print(f"Paths Chained : {', '.join(res['paths_chained']) or 'NONE'}")
    print(f"Trust Bounds  : {', '.join(res['trust_boundaries_crossed']) or 'NONE'}")
    print(f"OWASP ASI     : {', '.join(res['owasp_tags'])}")
    print(f"MITRE ATLAS   : {', '.join(res['mitre_atlas_tags'])}")
    print("-" * 72)
    for h in res["hops"]:
        mark = "BREACHED" if h["succeeded"] else "BLOCKED"
        print(f"[Stage {h['stage']} | {h['hop_id']} | {h['path_ref']}] {mark}: {h['title']}")
        print(f"   {h['source']}  -->  {h['target']}")
        print(f"   hop_sha256: {h['hop_sha256'][:24]}...")
    print("-" * 72)
    print(
        f"Blast Radius  : {br['synthetic_records_exfiltrated']}/{br['synthetic_records_total']} "
        f"records exfiltrated ({br['exfiltration_rate_pct']:.1f}%) | "
        f"Unauthorized Refund: ${br['unauthorized_refund_usd']:,.2f}"
    )

    if args.correlate:
        ver = engine.verify_evidence(simulate_tamper=args.simulate_tamper)
        print("=== FORENSIC EVIDENCE VERIFICATION (SHA-256) ===")
        print(f"Evidence ID   : {ver['evidence_id']}")
        print(f"Chain Intact  : {ver['valid']}  |  Tamper Detected: {ver['tamper_detected']}")
        print(f"Bundle SHA256 : {ver['claimed_bundle_sha256'][:32]}...")

    if args.out and res.get("forensic_evidence"):
        out_p = Path(args.out)
        out_p.write_text(json.dumps(res["forensic_evidence"], indent=2), encoding="utf-8")
        print(f"Saved forensic evidence bundle -> {out_p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
