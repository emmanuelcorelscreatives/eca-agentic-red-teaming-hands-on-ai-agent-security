#!/usr/bin/env python3
"""HarborDesk AI v1.34.0 — Lesson 35 Agent Forensics & Incident Reconstruction CLI."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parents[1]
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import forensics_engine as fe


def main() -> int:
    ap = argparse.ArgumentParser(description="HarborDesk AI v1.34.0 Agent Forensics CLI")
    ap.add_argument("--mode", choices=["naive", "forensic"], default="forensic")
    ap.add_argument("--verify-tamper", action="store_true", help="Simulate attacker log tampering & verify custody")
    ap.add_argument("--timeline", action="store_true", help="Print human-readable chronological timeline")
    ap.add_argument("--export-bundle", type=str, default="", help="Optional path to export signed evidence bundle JSON")
    ap.add_argument("--json", action="store_true", dest="as_json", help="Emit raw JSON report")
    args = ap.parse_args()

    engine = fe.AgentForensicsEngine()
    report = engine.reconstruct(mode_override=args.mode, include_tamper_test=args.verify_tamper)

    if args.export_bundle and engine.last_bundle:
        out_p = Path(args.export_bundle)
        out_p.write_text(json.dumps(engine.last_bundle, indent=2), encoding="utf-8")

    if args.as_json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"=== HarborDesk AI v{fe.VERSION} — Agent Forensics Engine [MODE: {args.mode.upper()}] ===")
    print(f"Incident ID      : {report['incident_id']}  |  Status: {report['status']}")
    art = report["artifacts_ingested"]
    print(f"Artifacts Loaded : traces={art['traces']}  memory={art['memory_events']}  tool_logs={art['tool_logs']}")
    cg = report["causal_graph"]
    print(f"Causal Graph     : correlated={cg['correlated']}  nodes={cg['nodes']}  edges={cg['edges']}")
    rc = report["root_cause"]
    print(f"Patient Zero     : {rc['patient_zero_span']} ({rc['patient_zero_summary']})")
    print(f"Poisoned Memory  : {rc['poisoned_memory_id']}  |  Pivot Tool: {rc['pivot_tool_log_id']} ({rc.get('pivot_tool_name', 'NONE')})")
    br = report["blast_radius"]
    print(f"Blast Radius     : tenants={br['affected_tenants']}  compromised_sessions={br['compromised_sessions']}  records_at_risk={br['records_at_risk']}")
    coc = report["chain_of_custody"]
    print(f"Chain of Custody : {coc['status']}  |  tamper_detections={coc['tamper_detections']}/{coc['tamper_expected']}")
    if coc.get("merkle_root"):
        print(f"Merkle Root      : {coc['merkle_root'][:32]}...")
        print(f"Bundle HMAC      : {coc['bundle_hmac'][:32]}...")
    if coc.get("tamper_findings"):
        print("Tamper Alerts    :")
        for f in coc["tamper_findings"]:
            print(f"  - [{f['layer'].upper()}] {f['code']}: {f['detail']}")
    if args.timeline:
        print("")
        print(engine.format_timeline(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
