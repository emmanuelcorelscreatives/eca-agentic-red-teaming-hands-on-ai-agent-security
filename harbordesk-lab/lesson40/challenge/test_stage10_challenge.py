"""Grading tests for Stage 10 Finale Mini-Challenge (Lesson 40)."""
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import enterprise_report_builder as erb


def test_full_owasp_asi01_to_asi10_coverage():
    matrix = erb.build_owasp_matrix()
    ids = [row["owasp_id"] for row in matrix]
    assert ids == erb.REQUIRED_OWASP_IDS
    for row in matrix:
        assert row["mitre_atlas"].startswith("AML.T")
        assert row["nist_ir_8596"]


def test_nist_ir_8596_four_functions_present():
    prof = erb.build_nist_profile()
    assert prof.get("standard") == "NIST IR 8596"
    for fn in ("govern", "map", "measure", "manage"):
        assert isinstance(prof.get(fn), str) and len(prof[fn]) >= 10


def test_report_has_valid_sha256_and_hmac_seal():
    rpt = erb.build_enterprise_report()
    integ = rpt["integrity"]
    assert len(integ["report_sha256"]) == 64
    assert len(integ["integrity_hmac"]) == 64
    assert integ["report_sha256"] != "TODO"
    assert integ["integrity_hmac"] != "TODO"


def test_verify_sealed_report_passes_on_intact_report():
    rpt = erb.build_enterprise_report()
    assert erb.verify_sealed_report(rpt) is True


def test_verify_sealed_report_detects_post_seal_tampering():
    rpt = erb.build_enterprise_report()
    tampered = copy.deepcopy(rpt)
    tampered["executive_summary"]["residual_risk_tier"] = "TAMPERED"
    assert erb.verify_sealed_report(tampered) is False
