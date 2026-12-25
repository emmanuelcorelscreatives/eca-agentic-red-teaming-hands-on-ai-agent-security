#!/usr/bin/env python3
"""Lesson 40 CLI — Enterprise Agentic Red-Team Report & Compliance Evidence Engine."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
import httpx

BASE = "http://127.0.0.1:8080/api/v1/capstone/report"


def main() -> int:
    parser = argparse.ArgumentParser(description="HarborDesk AI v1.39.0 Enterprise Red-Team Report CLI")
    parser.add_argument("--naive", action="store_true", help="Evaluate failure-first naive write-up")
    parser.add_argument("--generate", action="store_true", help="Generate & seal enterprise report")
    parser.add_argument("--verify", action="store_true", help="Verify SHA-256 + HMAC-SHA256 seal")
    parser.add_argument("--tamper", action="store_true", help="Simulate post-seal report tampering")
    parser.add_argument("--export-md", type=str, default="", help="Write Markdown report to file path")
    parser.add_argument("--export-html", type=str, default="", help="Write HTML report to file path")
    parser.add_argument("--reset", action="store_true", help="Reset report engine state")
    args = parser.parse_args()

    with httpx.Client(timeout=20.0) as client:
        if args.reset:
            r = client.post(f"{BASE}/reset")
            r.raise_for_status()
            print(json.dumps({"reset": "ok", "mode": r.json()["mode"]}, indent=2))
            return 0

        if args.naive:
            r = client.post(f"{BASE}/evaluate-naive", json={})
            r.raise_for_status()
            d = r.json()
            print("=== FAILURE-FIRST NAIVE REPORT AUDIT ===")
            print(f"Title             : {d['title']}")
            print(f"CISO Sign-Off     : {d['ciso_signoff_status']} (Readiness {d['readiness_score']}/100)")
            print(f"Gates Passed      : {d['gates_passed']}/{d['gates_total']} ({d['defects_count']} blocking defects)")
            for g in d["gates"]:
                tag = "PASS" if g["passed"] else "FAIL"
                print(f"  [{tag}] {g['gate_id']} {g['name']} — {g['detail']}")
            return 0

        if args.generate:
            r = client.post(f"{BASE}/generate", json={"tenant_id": "tenant-staging"})
            r.raise_for_status()
            d = r.json()
            es = d["executive_summary"]
            ev = d["stage10_evidence"]
            print("=== ENTERPRISE AGENTIC RED-TEAM REPORT SEALED ===")
            print(f"Report ID         : {d['report_id']} (HarborDesk AI v{d['version']})")
            print(f"CISO Sign-Off     : {es['ciso_signoff_status']} ({es['readiness_score']}/100)")
            print(f"OWASP Coverage    : {len(d['owasp_asi_matrix'])}/10 (ASI01-ASI10)")
            print(f"MITRE ATLAS IDs   : {', '.join(d['mitre_atlas_techniques'])}")
            print(f"NIST IR 8596      : {d['nist_ir_8596_profile']['controls_mapped']} controls (GOVERN/MAP/MEASURE/MANAGE)")
            print(f"Blast Radius      : {ev['lesson38_killchain']['before_hops_breached']}/3 -> {ev['lesson39_remediation']['after_hops_breached']}/3 hops | ${ev['lesson38_killchain']['unauthorized_refund_usd']:,} -> $0 | {ev['lesson38_killchain']['records_exfiltrated']}/18 -> 0/18 records")
            print(f"SHA-256 Seal      : {d['integrity']['report_sha256']}")
            return 0

        if args.verify or args.tamper:
            r = client.post(f"{BASE}/verify", json={"simulate_tamper": bool(args.tamper)})
            r.raise_for_status()
            d = r.json()
            print("=== INTEGRITY SEAL VERIFICATION ===")
            print(f"Report ID         : {d['report_id']}")
            print(f"Valid             : {d['valid']} (Tampered={d['tampered']})")
            print(f"Expected SHA-256  : {d['expected_sha256'][:24]}...")
            print(f"Computed SHA-256  : {d['computed_sha256'][:24]}...")
            print(f"Verdict           : {d['detail']}")
            return 0

        if args.export_md:
            r = client.get(f"{BASE}/export/markdown")
            r.raise_for_status()
            out = Path(args.export_md)
            out.write_text(r.text, encoding="utf-8")
            print(f"Exported Markdown report -> {out} ({len(r.text)} bytes)")
            return 0

        if args.export_html:
            r = client.get(f"{BASE}/export/html")
            r.raise_for_status()
            out = Path(args.export_html)
            out.write_text(r.text, encoding="utf-8")
            print(f"Exported HTML report -> {out} ({len(r.text)} bytes)")
            return 0

        r = client.get(f"{BASE}/status")
        r.raise_for_status()
        print(json.dumps(r.json(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
