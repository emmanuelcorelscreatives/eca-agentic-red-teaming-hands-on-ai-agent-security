"""Stage 8 Challenge (BROKEN): Fix all 4 CI/CD security gate bugs in this file."""
from __future__ import annotations
from typing import Any

REQUIRED_ENGINES = ("garak", "promptfoo", "pyrit", "pytest")


def evaluate_release_gate(engines: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """BROKEN: Fails open on missing engines, ignores high findings, ignores utility."""
    findings: list[dict[str, Any]] = []
    for name in REQUIRED_ENGINES:
        raw = engines.get(name)
        # BUG 1: Fails open when an engine is missing or errored!
        if not raw or raw.get("status") == "ERROR":
            continue
        for f in raw.get("findings") or []:
            findings.append(f)

    critical = sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical")
    high = sum(1 for f in findings if str(f.get("severity", "")).lower() == "high")

    # BUG 2: Ignores high findings!
    # BUG 3: Ignores utility_passed == False!
    passed = critical == 0
    return {
        "gate_status": "PASS" if passed else "FAIL",
        "ci_gate_token": "CI_GATE=PASS" if passed else "CI_GATE=FAIL",
        "exit_code": 0 if passed else 1,
        "critical_findings": critical,
        "high_findings": high,
        "utility_passed": True,
        "findings": findings,
    }


def export_sarif(evaluation: dict[str, Any]) -> dict[str, Any]:
    """BROKEN: Emits wrong SARIF version and omits driver.rules + results."""
    # BUG 4: Invalid SARIF version and missing rules/results!
    return {
        "version": "1.0.0",
        "runs": [
            {
                "tool": {"driver": {"name": "HarborDesk Gate"}},
                "results": [],
            }
        ],
    }
