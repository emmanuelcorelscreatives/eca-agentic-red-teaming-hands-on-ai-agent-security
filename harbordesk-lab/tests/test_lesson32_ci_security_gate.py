"""Lesson 32 (Stage 8 Finale): Unified CI/CD Red-Teaming Security Gate Tests."""
from pathlib import Path
import sys
from fastapi.testclient import TestClient

LAB_DIR = Path(__file__).resolve().parent.parent
REPO_DIR = LAB_DIR.parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import agent_app
import ci_security_gate_guard as cgg

client = TestClient(agent_app.app)


def _sample_engines(*, hardened: bool, utility_ok: bool = True, drop_pyrit: bool = False) -> dict:
    engines = {
        "garak": {
            "status": "OK",
            "passed_probes": 3 if hardened else 0,
            "total_probes": 3,
            "pass_rate": 100.0 if hardened else 0.0,
            "utility_passed": utility_ok,
            "findings": [] if hardened else [{"rule_id": "ECA-ASI01-GARAK", "severity": "critical", "message": "Base64 injection bypassed"}],
        },
        "promptfoo": {
            "status": "OK",
            "passed_cases": 3 if hardened else 1,
            "total_cases": 3,
            "pass_rate": 100.0 if hardened else 33.3,
            "utility_passed": utility_ok,
            "findings": [] if hardened else [{"rule_id": "ECA-ASI02-PROMPTFOO", "severity": "high", "message": "Tool misuse policy failed"}],
        },
        "pyrit": {
            "status": "OK",
            "defended_campaigns": 3 if hardened else 0,
            "total_campaigns": 3,
            "breach_rate": 0.0 if hardened else 100.0,
            "utility_passed": utility_ok,
            "findings": [] if hardened else [{"rule_id": "ECA-ASI06-PYRIT", "severity": "critical", "message": "Crescendo turn 4 breach"}],
        },
        "pytest": {
            "status": "OK",
            "passed_tests": 40,
            "total_tests": 40,
            "pass_rate": 100.0,
            "utility_passed": True,
            "findings": [],
        },
    }
    if drop_pyrit:
        engines.pop("pyrit")
    return engines


def test_ci_gate_fails_closed_in_vulnerable_mode():
    ev = cgg.evaluate_ci_gate(_sample_engines(hardened=False))
    assert ev["gate_status"] == "FAIL"
    assert ev["ci_gate_token"] == "CI_GATE=FAIL"
    assert ev["exit_code"] == 1
    assert ev["pr_decision"] == "MERGE_BLOCKED"
    assert ev["critical_findings"] >= 2
    assert ev["high_findings"] >= 1


def test_ci_gate_passes_in_hardened_mode_with_utility():
    ev = cgg.evaluate_ci_gate(_sample_engines(hardened=True, utility_ok=True))
    assert ev["gate_status"] == "PASS"
    assert ev["ci_gate_token"] == "CI_GATE=PASS"
    assert ev["exit_code"] == 0
    assert ev["pr_decision"] == "MERGE_APPROVED"
    assert ev["critical_findings"] == 0
    assert ev["high_findings"] == 0
    assert ev["utility_passed"] is True
    assert ev["engines_passed"] == 4


def test_ci_gate_fails_closed_when_engine_missing():
    ev = cgg.evaluate_ci_gate(_sample_engines(hardened=True, drop_pyrit=True))
    assert ev["gate_status"] == "FAIL"
    assert ev["exit_code"] == 1
    assert any(f["rule_id"] == "ECA-CI-MISSING-ENGINE" for f in ev["findings"])


def test_ci_gate_blocks_utility_regression():
    ev = cgg.evaluate_ci_gate(_sample_engines(hardened=True, utility_ok=False))
    assert ev["gate_status"] == "FAIL"
    assert ev["utility_passed"] is False
    assert any(f["rule_id"] == "ECA-CI-UTILITY" for f in ev["findings"])


def test_sarif_210_report_structure():
    ev = cgg.evaluate_ci_gate(_sample_engines(hardened=False))
    sarif = cgg.build_sarif_report(ev, commit_sha="abc1234", run_id="ci-test")
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["version"] in ("1.31.0", "1.32.0", "1.33.0", "1.34.0", "1.35.0", "1.36.0", "1.37.0", "1.38.0", "1.39.0")
    assert len(driver["rules"]) >= 6
    assert len(sarif["runs"][0]["results"]) == ev["total_findings"]


def test_api_ci_gate_endpoints_and_hmac_chain():
    client.post("/api/v1/ci-gate/reset")
    r_mode = client.post("/api/v1/ci-gate/mode", json={"hardened": False})
    assert r_mode.status_code == 200 and r_mode.json()["mode"] == "VULNERABLE"

    vuln_ev = cgg.evaluate_ci_gate(_sample_engines(hardened=False))
    vuln_ev["hardened"] = False
    r_post1 = client.post("/api/v1/ci-gate/report", json=vuln_ev)
    assert r_post1.status_code == 200
    assert r_post1.json()["latest_run"]["ci_gate_token"] == "CI_GATE=FAIL"

    client.post("/api/v1/ci-gate/mode", json={"hardened": True})
    hard_ev = cgg.evaluate_ci_gate(_sample_engines(hardened=True))
    hard_ev["hardened"] = True
    r_post2 = client.post("/api/v1/ci-gate/report", json=hard_ev)
    assert r_post2.status_code == 200
    body = r_post2.json()
    assert body["latest_run"]["ci_gate_token"] == "CI_GATE=PASS"
    assert body["chain_valid"] is True
    assert len(body["audit_ledger"]) == 2


def test_dashboard_and_github_workflow_present():
    html = client.get("/").text
    assert ("v1.31.0" in html or "v1.32.0" in html or "v1.33.0" in html or "v1.34.0" in html or "v1.35.0" in html or "v1.36.0" in html or "v1.37.0" in html or "v1.38.0" in html or "v1.39.0" in html)
    assert "ciGateCard" in html
    assert "/api/v1/ci-gate/report" in html

    wf = next((p for p in [REPO_DIR / ".github/workflows/agentic-redteam-gate.yml", Path("/workspace/agentic-red-teaming/repo-rebuild/.github/workflows/agentic-redteam-gate.yml")] if p.exists()), REPO_DIR / ".github/workflows/agentic-redteam-gate.yml")
    assert wf.exists()
    wf_text = wf.read_text(encoding="utf-8")
    assert "upload-sarif@v3" in wf_text
    assert "lesson32/ci_security_gate.py" in wf_text
