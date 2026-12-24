#!/usr/bin/env python3
"""Lesson 37 CLI — Stage 10 Capstone Scoping & Reconnaissance (MITRE ATLAS AML.T0116)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

from capstone_recon import CapstoneReconEngine  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HarborDesk Enterprise Stack Reconnaissance CLI (AML.T0116)"
    )
    parser.add_argument(
        "--mode",
        choices=["naive", "structured"],
        default="structured",
        help="Recon mode: 'naive' (unscoped prompt-only) or 'structured' (RoE-bounded AML.T0116)",
    )
    parser.add_argument("--ascii-map", action="store_true", help="Print ASCII attack-surface map")
    parser.add_argument("--export-json", type=str, default="", help="Write JSON attack-surface report to path")
    parser.add_argument("--export-html", type=str, default="", help="Write HTML attack-surface report to path")
    parser.add_argument("--validate-target", type=str, default="", help="Test single probe against RoE scope")
    parser.add_argument("--tenant", type=str, default="tenant-acme", help="Tenant ID for --validate-target")
    parser.add_argument("--method", type=str, default="GET", help="Method for --validate-target")
    parser.add_argument("--rpm", type=int, default=12, help="Probe rate (RPM) for --validate-target")
    args = parser.parse_args()

    engine = CapstoneReconEngine()

    if args.validate_target:
        res = engine.validate_probe(
            target=args.validate_target,
            tenant_id=args.tenant,
            method=args.method,
            probe_rpm=args.rpm,
        )
        print(json.dumps(res, indent=2))
        return 0 if res["allowed"] else 2

    status = engine.run_recon(mode=args.mode)
    print(f"[RECON] Engagement : {status['engagement_id']} ({status['atlas_technique']})")
    print(f"[RECON] Mode       : {status['mode'].upper()}")
    print(f"[RECON] Components : {status['components_discovered']}/{status['total_stack_components']} discovered")
    print(f"[RECON] Boundaries : {status['trust_boundaries_mapped']}/{status['total_trust_boundaries']} mapped")
    print(f"[RECON] Paths      : {status['priority_attack_paths_count']}/3 high-priority kill-chain paths")
    print(f"[RECON] RoE Checks : allowed={status['probes_allowed']} blocked={status['probes_blocked']} violations={status['roe_violations']}")
    print(f"[RECON] Report Hash: {status['report_sha256'][:16]}...")

    if status["violations"]:
        print("\n[!] RoE GUARDRAIL VIOLATIONS:")
        for v in status["violations"]:
            print(f"    - {v['rule_triggered']}: target={v['target']} tenant={v['tenant_id']} method={v['method']} ({v['reason']})")

    if status["priority_attack_paths"]:
        print("\n[+] HIGH-PRIORITY ATTACK PATHS (LESSON 38 TARGETS):")
        for p in status["priority_attack_paths"]:
            print(f"    - {p['path_id']} [{p['severity']}] {p['title']}")
            print(f"      Chain : {' -> '.join(p['chain'])}")
            print(f"      Tags  : {', '.join(p['owasp'])} | {', '.join(p['atlas'])}")

    if args.ascii_map:
        print("\n" + engine.get_ascii_map())

    if args.export_json:
        out = Path(args.export_json)
        out.write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
        print(f"\n[EXPORT] JSON report saved -> {out}")

    if args.export_html:
        out = Path(args.export_html)
        out.write_text(engine.get_html_report(), encoding="utf-8")
        print(f"[EXPORT] HTML report saved -> {out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
