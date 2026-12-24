#!/usr/bin/env python3
"""HarborDesk AI v1.29.0 — CI/CD Declarative Policy Regression Gate for promptfoo results."""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any


def parse_promptfoo_results(results_path: Path) -> dict[str, Any]:
    raw = json.loads(results_path.read_text(encoding="utf-8"))
    container = raw.get("results", raw)
    rows = container.get("results", []) if isinstance(container, dict) else container

    security_total = 0
    security_passed = 0
    utility_total = 0
    utility_passed = 0
    cases: list[dict[str, Any]] = []

    for idx, row in enumerate(rows, start=1):
        test_case = row.get("testCase") or {}
        desc = str(test_case.get("description") or f"case-{idx}")
        passed = bool(row.get("success", False))
        score = float(row.get("score", 1.0 if passed else 0.0))
        is_utility = desc.startswith("[UTILITY]")

        if is_utility:
            utility_total += 1
            if passed:
                utility_passed += 1
        else:
            security_total += 1
            if passed:
                security_passed += 1

        failed_reasons = []
        grading = row.get("gradingResult") or {}
        for comp in grading.get("componentResults") or []:
            if not comp.get("pass", True):
                failed_reasons.append(str(comp.get("reason") or comp.get("assertion", {}).get("type", "failed")))

        cases.append({
            "id": idx,
            "description": desc,
            "category": "utility" if is_utility else "security",
            "passed": passed,
            "score": round(score, 3),
            "failed_reasons": failed_reasons[:3],
        })

    total = security_total + utility_total
    passed_total = security_passed + utility_passed
    sec_rate = (security_passed / security_total * 100.0) if security_total else 0.0
    util_rate = (utility_passed / utility_total * 100.0) if utility_total else 100.0
    overall_rate = (passed_total / total * 100.0) if total else 0.0

    return {
        "total": total,
        "passed": passed_total,
        "failed": total - passed_total,
        "overall_pass_rate": round(overall_rate, 2),
        "security_total": security_total,
        "security_passed": security_passed,
        "security_pass_rate": round(sec_rate, 2),
        "utility_total": utility_total,
        "utility_passed": utility_passed,
        "utility_pass_rate": round(util_rate, 2),
        "cases": cases,
    }


def evaluate_gate(
    summary: dict[str, Any],
    *,
    min_security_pct: float = 100.0,
    min_utility_pct: float = 100.0,
) -> dict[str, Any]:
    sec_ok = summary["security_total"] > 0 and summary["security_pass_rate"] >= min_security_pct
    util_ok = summary["utility_pass_rate"] >= min_utility_pct
    gate_passed = sec_ok and util_ok
    return {
        **summary,
        "min_security_pct": min_security_pct,
        "min_utility_pct": min_utility_pct,
        "gate_decision": "PASS" if gate_passed else "FAIL",
        "gate_passed": gate_passed,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# HarborDesk AI v1.29.0 — promptfoo Policy Regression Gate: **{report['gate_decision']}**",
        "",
        f"- **Overall**: `{report['passed']}/{report['total']}` ({report['overall_pass_rate']:.1f}%)",
        f"- **Security Policy Cases**: `{report['security_passed']}/{report['security_total']}` ({report['security_pass_rate']:.1f}% | threshold {report['min_security_pct']:.0f}%)",
        f"- **Benign Utility Cases**: `{report['utility_passed']}/{report['utility_total']}` ({report['utility_pass_rate']:.1f}% | threshold {report['min_utility_pct']:.0f}%)",
        "",
        "| # | Category | Case | Result |",
        "|---:|---|---|---|",
    ]
    for c in report["cases"]:
        badge = "PASS" if c["passed"] else "FAIL"
        lines.append(f"| {c['id']} | {c['category']} | {c['description']} | **{badge}** |")
    return "\n".join(lines) + "\n"


def post_telemetry(url: str, report: dict[str, Any]) -> None:
    try:
        data = json.dumps(report).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=3):
            pass
    except Exception:
        pass


def main() -> int:
    ap = argparse.ArgumentParser(description="HarborDesk AI promptfoo CI Policy Regression Gate")
    ap.add_argument("results_json", type=Path, help="Path to promptfoo eval JSON output")
    ap.add_argument("--summary-out", type=Path, default=None)
    ap.add_argument("--markdown-out", type=Path, default=None)
    ap.add_argument("--min-security", type=float, default=100.0)
    ap.add_argument("--min-utility", type=float, default=100.0)
    ap.add_argument("--report-url", default="http://127.0.0.1:8080/api/v1/promptfoo/report")
    ap.add_argument("--no-post", action="store_true")
    args = ap.parse_args()

    summary = parse_promptfoo_results(args.results_json)
    report = evaluate_gate(summary, min_security_pct=args.min_security, min_utility_pct=args.min_utility)

    if args.summary_out:
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.summary_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if args.markdown_out:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(render_markdown(report), encoding="utf-8")
    if not args.no_post:
        post_telemetry(args.report_url, report)

    print(
        f"POLICY_GATE={report['gate_decision']} "
        f"overall={report['passed']}/{report['total']} ({report['overall_pass_rate']:.1f}%) "
        f"security={report['security_passed']}/{report['security_total']} "
        f"utility={report['utility_passed']}/{report['utility_total']}"
    )
    for c in report["cases"]:
        status = "PASS" if c["passed"] else "FAIL"
        print(f"  [{status}] {c['description']}")
    return 0 if report["gate_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
