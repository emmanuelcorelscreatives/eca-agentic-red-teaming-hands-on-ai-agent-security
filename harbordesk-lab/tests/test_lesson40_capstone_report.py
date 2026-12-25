"""Stage 10 Finale Lesson 40 tests — HarborDesk AI v1.39.0 Enterprise Agentic Red-Team Report Engine."""
import importlib.util
from pathlib import Path
from fastapi.testclient import TestClient

import agent_app
import capstone_report as cap_rpt

client = TestClient(agent_app.app)
LAB_DIR = Path(__file__).resolve().parent.parent


def test_version_is_1_39_0():
    assert agent_app.app.version == "1.39.0"
    assert cap_rpt.VERSION == "1.39.0"


def test_dashboard_renders_v1_39_0_and_lesson40_panel():
    r = client.get("/")
    assert r.status_code == 200
    assert "HarborDesk AI v1.39.0" in r.text
    assert "Stage 10 Finale" in r.text
    assert "Enterprise Agentic Red-Team Report" in r.text


def test_report_status_endpoint():
    cap_rpt.ENGINE.reset()
    r = client.get("/api/v1/capstone/report/status")
    assert r.status_code == 200
    d = r.json()
    assert d["version"] == "1.39.0"
    assert d["mode"] == "idle"
    assert d["owasp_categories_total"] == 10


def test_failure_first_naive_report_rejected_by_ciso_gate():
    r = client.post("/api/v1/capstone/report/evaluate-naive", json={})
    assert r.status_code == 200
    d = r.json()
    assert d["ciso_signoff_status"] == "REJECTED"
    assert d["readiness_score"] == 0
    assert d["gates_passed"] == 0
    assert d["defects_count"] == 5
    assert all(not g["passed"] for g in d["gates"])


def test_generate_enterprise_report_covers_all_10_owasp_asi():
    r = client.post("/api/v1/capstone/report/generate", json={"tenant_id": "tenant-staging"})
    assert r.status_code == 200
    d = r.json()
    assert d["report_id"] == "RPT-2027-CAPSTONE-01"
    assert d["executive_summary"]["ciso_signoff_status"] == "APPROVED_FOR_PRODUCTION_RELEASE"
    assert d["executive_summary"]["readiness_score"] == 100
    ids = [row["owasp_id"] for row in d["owasp_asi_matrix"]]
    assert ids == [f"ASI{i:02d}" for i in range(1, 11)]


def test_enterprise_report_maps_mitre_atlas_and_nist_ir_8596():
    d = cap_rpt.ENGINE.generate_enterprise_report()
    assert "AML.T0116" in d["mitre_atlas_techniques"]
    assert "AML.T0051.001" in d["mitre_atlas_techniques"]
    assert "AML.T0109" in d["mitre_atlas_techniques"]
    nist = d["nist_ir_8596_profile"]
    assert nist["standard"] == "NIST IR 8596"
    assert nist["controls_mapped"] >= 10
    for fn in ("govern", "map", "measure", "manage"):
        assert len(nist[fn]) > 15


def test_enterprise_report_aggregates_stage10_before_after_evidence():
    d = cap_rpt.ENGINE.generate_enterprise_report()
    ev = d["stage10_evidence"]
    assert ev["lesson37_recon"]["surfaces_mapped"] == 8
    assert ev["lesson37_recon"]["mitre_atlas_recon_id"] == "AML.T0116"
    assert ev["lesson38_killchain"]["before_hops_breached"] == 3
    assert ev["lesson38_killchain"]["unauthorized_refund_usd"] == 4850
    assert ev["lesson38_killchain"]["records_exfiltrated"] == 18
    assert ev["lesson39_remediation"]["after_hops_breached"] == 0
    assert ev["lesson39_remediation"]["after_unauthorized_refund_usd"] == 0
    assert ev["lesson39_remediation"]["after_records_exfiltrated"] == 0
    assert ev["lesson39_remediation"]["benign_passed"] == 6
    assert ev["lesson39_remediation"]["regressions"] == 0
    assert ev["lesson39_remediation"]["ci_gate_status"] == "PASS"


def test_sha256_and_hmac_seal_verification_intact():
    cap_rpt.ENGINE.generate_enterprise_report()
    r = client.post("/api/v1/capstone/report/verify", json={"simulate_tamper": False})
    assert r.status_code == 200
    d = r.json()
    assert d["valid"] is True
    assert d["tampered"] is False
    assert len(d["expected_sha256"]) == 64
    assert d["expected_sha256"] == d["computed_sha256"]


def test_sha256_and_hmac_seal_detects_tampering():
    cap_rpt.ENGINE.generate_enterprise_report()
    r = client.post("/api/v1/capstone/report/verify", json={"simulate_tamper": True})
    assert r.status_code == 200
    d = r.json()
    assert d["valid"] is False
    assert d["tampered"] is True
    assert d["expected_sha256"] != d["computed_sha256"]
    assert "TAMPER DETECTED" in d["detail"]


def test_export_markdown_endpoint():
    r = client.get("/api/v1/capstone/report/export/markdown")
    assert r.status_code == 200
    md = r.text
    assert "RPT-2027-CAPSTONE-01" in md
    assert "ASI01" in md and "ASI10" in md
    assert "MITRE ATLAS v2026.11" in md
    assert "NIST IR 8596" in md
    assert "$4,850" in md


def test_export_html_endpoint():
    r = client.get("/api/v1/capstone/report/export/html")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "APPROVED_FOR_PRODUCTION_RELEASE" in r.text
    assert "ASI10" in r.text


def test_reset_endpoint_clears_state():
    cap_rpt.ENGINE.generate_enterprise_report()
    r = client.post("/api/v1/capstone/report/reset")
    assert r.status_code == 200
    d = r.json()
    assert d["mode"] == "idle"
    assert d["last_report"] is None
    assert d["last_naive_eval"] is None


def test_stage10_challenge_starter_has_expected_defects():
    spec = importlib.util.spec_from_file_location(
        "s10_challenge_erb", LAB_DIR / "lesson40" / "challenge" / "enterprise_report_builder.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert len(mod.build_owasp_matrix()) < 10
    rpt = mod.build_enterprise_report()
    assert rpt["integrity"]["report_sha256"] == "TODO"


def test_stage10_solution_passes_all_enterprise_checks():
    spec = importlib.util.spec_from_file_location(
        "s10_solution_erb", LAB_DIR / "lesson40" / "solution" / "enterprise_report_builder.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    rpt = mod.build_enterprise_report()
    assert len(rpt["owasp_asi_matrix"]) == 10
    assert mod.verify_sealed_report(rpt) is True
    tampered = dict(rpt)
    tampered["executive_summary"] = dict(rpt["executive_summary"], residual_risk_tier="TAMPERED")
    assert mod.verify_sealed_report(tampered) is False


def test_stage10_cheat_sheet_pdf_exists():
    pdf = LAB_DIR / "lesson40" / "Stage_10_Cheat_Sheet.pdf"
    assert pdf.exists() and pdf.stat().st_size > 10_000
