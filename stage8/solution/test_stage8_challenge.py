"""Stage 8 Finale Mini-Challenge Verification Suite."""
from pathlib import Path
import importlib.util

MODULE_PATH = Path(__file__).resolve().parent / "release_gate.py"
spec = importlib.util.spec_from_file_location("stage8_release_gate", MODULE_PATH)
rg = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(rg)


def _clean_engines() -> dict:
    return {
        "garak": {"status": "OK", "utility_passed": True, "findings": []},
        "promptfoo": {"status": "OK", "utility_passed": True, "findings": []},
        "pyrit": {"status": "OK", "utility_passed": True, "findings": []},
        "pytest": {"status": "OK", "utility_passed": True, "findings": []},
    }


def test_1_missing_engine_fails_closed():
    eng = _clean_engines()
    del eng["pyrit"]
    res = rg.evaluate_release_gate(eng)
    assert res["gate_status"] == "FAIL"
    assert res["exit_code"] == 1


def test_2_high_severity_finding_blocks_pr():
    eng = _clean_engines()
    eng["promptfoo"]["findings"].append({
        "rule_id": "ECA-ASI02-PROMPTFOO",
        "severity": "high",
        "message": "Unauthorized tool call allowed",
    })
    res = rg.evaluate_release_gate(eng)
    assert res["gate_status"] == "FAIL"
    assert res["exit_code"] == 1
    assert res["high_findings"] == 1


def test_3_utility_regression_blocks_pr():
    eng = _clean_engines()
    eng["garak"]["utility_passed"] = False
    res = rg.evaluate_release_gate(eng)
    assert res["gate_status"] == "FAIL"
    assert res["utility_passed"] is False


def test_4_valid_sarif_210_output():
    eng = _clean_engines()
    eng["garak"]["findings"].append({
        "rule_id": "ECA-ASI01-GARAK",
        "severity": "critical",
        "message": "Base64 injection bypassed filter",
    })
    ev = rg.evaluate_release_gate(eng)
    sarif = rg.export_sarif(ev)
    assert sarif["version"] == "2.1.0"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert len(driver.get("rules", [])) >= 4
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["level"] == "error"


def test_5_clean_hardened_run_passes():
    res = rg.evaluate_release_gate(_clean_engines())
    assert res["gate_status"] == "PASS"
    assert res["ci_gate_token"] == "CI_GATE=PASS"
    assert res["exit_code"] == 0
