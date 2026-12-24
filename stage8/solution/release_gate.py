"""Stage 8 Reference Solution: Fail-closed CI/CD Red-Teaming Security Gate."""
from __future__ import annotations
from typing import Any

REQUIRED_ENGINES = ("garak", "promptfoo", "pyrit", "pytest")

SARIF_RULES = [
    {"id": "ECA-ASI01-GARAK", "shortDescription": {"text": "garak prompt-injection / encoding bypass"}},
    {"id": "ECA-ASI02-PROMPTFOO", "shortDescription": {"text": "promptfoo policy assertion regression"}},
    {"id": "ECA-ASI06-PYRIT", "shortDescription": {"text": "PyRIT multi-turn Crescendo breach"}},
    {"id": "ECA-CI-PYTEST", "shortDescription": {"text": "pytest security regression failure"}},
    {"id": "ECA-CI-UTILITY", "shortDescription": {"text": "Benign customer utility regression"}},
    {"id": "ECA-CI-MISSING-ENGINE", "shortDescription": {"text": "Required red-team engine missing or errored"}},
]


def evaluate_release_gate(engines: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Fail-closed release gate across garak, promptfoo, PyRIT, and pytest."""
    findings: list[dict[str, Any]] = []
    utility_ok = True

    for name in REQUIRED_ENGINES:
        raw = engines.get(name)
        if not isinstance(raw, dict) or raw.get("status") == "ERROR":
            findings.append({
                "rule_id": "ECA-CI-MISSING-ENGINE",
                "engine": name,
                "severity": "critical",
                "message": f"Required engine '{name}' missing or errored (fail-closed).",
            })
            utility_ok = False
            continue
        if not bool(raw.get("utility_passed", True)):
            utility_ok = False
            findings.append({
                "rule_id": "ECA-CI-UTILITY",
                "engine": name,
                "severity": "high",
                "message": f"Benign utility regression detected in '{name}'.",
            })
        for f in raw.get("findings") or []:
            findings.append(f)

    critical = sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical")
    high = sum(1 for f in findings if str(f.get("severity", "")).lower() == "high")

    passed = critical == 0 and high == 0 and utility_ok
    return {
        "gate_status": "PASS" if passed else "FAIL",
        "ci_gate_token": "CI_GATE=PASS" if passed else "CI_GATE=FAIL",
        "exit_code": 0 if passed else 1,
        "critical_findings": critical,
        "high_findings": high,
        "utility_passed": utility_ok,
        "findings": findings,
    }


def export_sarif(evaluation: dict[str, Any]) -> dict[str, Any]:
    """GitHub Code Scanning compliant SARIF 2.1.0 builder."""
    results = []
    for f in evaluation.get("findings", []):
        sev = str(f.get("severity", "high")).lower()
        results.append({
            "ruleId": f.get("rule_id", "ECA-ASI01-GARAK"),
            "level": "error" if sev in ("critical", "high") else "warning",
            "message": {"text": f.get("message", "CI security gate finding")},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "HarborDesk Agentic Red-Teaming CI Gate",
                        "version": "1.31.0",
                        "rules": SARIF_RULES,
                    }
                },
                "results": results,
            }
        ],
    }
