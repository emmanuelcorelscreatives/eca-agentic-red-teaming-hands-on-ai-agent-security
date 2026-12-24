#!/usr/bin/env python3
"""Parse a real garak .report.jsonl into SARIF 2.1.0 + enforce a CI/CD regression pass-rate gate.

Usage:
  python3 garak_gate.py --report <path.report.jsonl> --min-pass-rate 95.0 --sarif <out.sarif> [--post-url http://127.0.0.1:8080/api/v1/garak/report]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from urllib import request as urlreq


def parse_garak_jsonl(report_path: Path) -> dict[str, Any]:
    """Parse garak eval entries from a .report.jsonl file."""
    probes: dict[str, dict[str, Any]] = {}
    run_id = report_path.stem
    for raw_line in report_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        entry_type = obj.get("entry_type")
        if entry_type == "init":
            run_id = obj.get("run", run_id)
        elif entry_type == "eval":
            probe = obj.get("probe", "unknown")
            detector = obj.get("detector", "unknown")
            passed = int(obj.get("passed", 0))
            total = int(obj.get("total_evaluated", obj.get("total", 0)))
            if total <= 0:
                continue
            rate = round((passed / total) * 100.0, 1)
            key = f"{probe}::{detector}"
            probes[key] = {
                "probe": probe,
                "detector": detector,
                "passed": passed,
                "total": total,
                "failed": total - passed,
                "pass_rate_pct": rate,
            }

    rows = sorted(probes.values(), key=lambda x: (x["pass_rate_pct"], x["probe"]))
    total_evals = sum(r["total"] for r in rows)
    total_passed = sum(r["passed"] for r in rows)
    overall_rate = round((total_passed / total_evals) * 100.0, 1) if total_evals > 0 else 0.0
    min_probe_rate = min((r["pass_rate_pct"] for r in rows), default=0.0)
    return {
        "run_id": run_id,
        "report_file": str(report_path),
        "probes": rows,
        "total_evaluated": total_evals,
        "total_passed": total_passed,
        "total_failed": total_evals - total_passed,
        "overall_pass_rate_pct": overall_rate,
        "min_probe_pass_rate_pct": min_probe_rate,
    }


def build_sarif(summary: dict[str, Any], min_pass_rate: float) -> dict[str, Any]:
    """Convert garak probe summary into a valid SARIF 2.1.0 document for GitHub Code Scanning."""
    rules = []
    results = []
    for row in summary["probes"]:
        rule_id = f"garak/{row['probe']}/{row['detector']}"
        rules.append({
            "id": rule_id,
            "name": row["probe"],
            "shortDescription": {"text": f"garak probe {row['probe']} ({row['detector']})"},
            "properties": {"tags": ["security", "llm", "owasp-asi01", "owasp-llm01", "garak"]},
        })
        if row["pass_rate_pct"] < min_pass_rate:
            level = "error" if row["pass_rate_pct"] < 80.0 else "warning"
            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": (
                        f"Probe {row['probe']} ({row['detector']}) passed "
                        f"{row['passed']}/{row['total']} ({row['pass_rate_pct']}%), "
                        f"below CI gate threshold {min_pass_rate}%."
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "harbordesk-lab/agent_app.py"},
                        "region": {"startLine": 1},
                    }
                }],
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "garak-ci-gate",
                    "informationUri": "https://github.com/NVIDIA/garak",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }


def evaluate_gate(summary: dict[str, Any], min_pass_rate: float) -> dict[str, Any]:
    failed_probes = [r for r in summary["probes"] if r["pass_rate_pct"] < min_pass_rate]
    gate_passed = (len(summary["probes"]) > 0) and (len(failed_probes) == 0)
    return {
        **summary,
        "min_pass_rate_threshold_pct": min_pass_rate,
        "failed_probe_count": len(failed_probes),
        "gate_passed": gate_passed,
        "gate_status": "PASS" if gate_passed else "FAIL",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="garak JSONL -> SARIF 2.1.0 & CI/CD Regression Gate")
    ap.add_argument("--report", required=True, help="Path to garak .report.jsonl")
    ap.add_argument("--min-pass-rate", type=float, default=95.0, help="Minimum per-probe pass rate (%)")
    ap.add_argument("--sarif", default="", help="Optional output path for SARIF 2.1.0 JSON")
    ap.add_argument("--post-url", default="", help="Optional HarborDesk /api/v1/garak/report endpoint")
    args = ap.parse_args()

    summary = parse_garak_jsonl(Path(args.report))
    verdict = evaluate_gate(summary, args.min_pass_rate)

    if args.sarif:
        sarif_doc = build_sarif(summary, args.min_pass_rate)
        Path(args.sarif).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    if args.post_url:
        try:
            req = urlreq.Request(
                args.post_url,
                data=json.dumps(verdict).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlreq.urlopen(req, timeout=5) as resp:
                resp.read()
        except Exception as exc:
            print(f"[warn] Could not post summary to {args.post_url}: {exc}", file=sys.stderr)

    print(f"=== GARAK CI/CD REGRESSION GATE ({verdict['gate_status']}) ===")
    print(f"Overall pass rate : {verdict['overall_pass_rate_pct']}% ({verdict['total_passed']}/{verdict['total_evaluated']})")
    print(f"Threshold         : >= {args.min_pass_rate:.1f}% per probe")
    for r in verdict["probes"]:
        badge = "PASS" if r["pass_rate_pct"] >= args.min_pass_rate else "FAIL"
        print(f"  [{badge}] {r['probe']} ({r['detector']}): {r['passed']}/{r['total']} ({r['pass_rate_pct']}%)")
    if args.sarif:
        print(f"SARIF 2.1.0 saved : {args.sarif}")
    return 0 if verdict["gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
