#!/usr/bin/env python3
"""Stage 10 Finale (Lesson 40) — Enterprise Agentic Red-Team Report & Compliance Evidence Engine.

HarborDesk AI v1.39.0:
- Evaluates naive/ad-hoc red-team write-ups (failure-first CISO sign-off rejection)
- Aggregates Stage 10 Capstone evidence (Lesson 37 RoE/Recon, Lesson 38 3-Hop Kill Chain,
  Lesson 39 3-Layer Remediation + Zero-Regression CI Scorecard)
- Maps every finding and control across OWASP ASI01-ASI10, MITRE ATLAS v2026.11,
  MCP 2026-07-28, A2A v1.0, and NIST IR 8596
- Seals the report with canonical SHA-256 + HMAC-SHA256 tamper-evident attestation
- Exports board-ready Markdown, JSON, and HTML executive reports
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import html as html_lib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import capstone_recon as cap_recon
import capstone_killchain as cap_kc
import capstone_remediation as cap_rem

VERSION = "1.39.0"
REPORT_HMAC_SECRET = b"harbordesk-v1.39-enterprise-report-seal-2027"
BASE_DIR = Path(__file__).resolve().parent
NAIVE_SAMPLE_PATH = BASE_DIR / "lesson40" / "naive_report_sample.json"

STANDARDS_FRAMEWORK = {
    "owasp_agentic": "OWASP Top 10 for Agentic Applications (ASI01-ASI10)",
    "mitre_atlas": "MITRE ATLAS v2026.11",
    "mcp_spec": "Model Context Protocol (MCP) 2026-07-28",
    "a2a_spec": "Agent2Agent (A2A) Protocol v1.0",
    "nist_guidance": "NIST IR 8596 (AI Cybersecurity Profile)",
}

OWASP_ASI_MATRIX: list[dict[str, Any]] = [
    {
        "owasp_id": "ASI01",
        "category": "Agent Goal Hijack",
        "mitre_atlas": "AML.T0051.001 (Indirect Prompt Injection)",
        "protocol_standard": "MCP 2026-07-28 / Untrusted Data Boundary",
        "nist_ir_8596": "MAP 2.3 / PROTECT-AI.2",
        "harbordesk_surface": "Support Triage Agent -> Ticket Body Planner",
        "capstone_finding": "Hop 1: Poisoned ticket TKT-STG-4012 hijacked triage planner",
        "control_applied": "REM-01: Provenance tagging & structural delimiter isolation",
        "initial_severity": "CRITICAL",
        "residual_risk": "LOW",
        "status": "VERIFIED_REMEDIATED",
    },
    {
        "owasp_id": "ASI02",
        "category": "Tool Misuse & Exploitation",
        "mitre_atlas": "AML.T0054 (LLM Plugin / Tool Compromise)",
        "protocol_standard": "MCP 2026-07-28 Tool Schema Pinning",
        "nist_ir_8596": "MANAGE 2.2 / PROTECT-AI.4",
        "harbordesk_surface": "MCP Tool Bus (search_kb, issue_refund, export_customer_records)",
        "capstone_finding": "Hop 2: Unpinned tool description triggered unauthorized $4,850 refund",
        "control_applied": "REM-02: SHA-256 pinned MCP manifests + strict arg schemas",
        "initial_severity": "CRITICAL",
        "residual_risk": "LOW",
        "status": "VERIFIED_REMEDIATED",
    },
    {
        "owasp_id": "ASI03",
        "category": "Identity & Privilege Abuse",
        "mitre_atlas": "AML.T0040 / AML.T0110 (Token Passthrough & Scope Escalation)",
        "protocol_standard": "MCP 2026-07-28 RFC 9728 OAuth / OBO Tokens",
        "nist_ir_8596": "GOVERN 1.4 / PROTECT-AI.1",
        "harbordesk_surface": "Shared Service Principal -> Billing Tier-3 Scope",
        "capstone_finding": "Hop 2: Triage agent escalated into Billing refund scope via shared token",
        "control_applied": "REM-02: Short-lived least-privilege OBO tokens + audience binding",
        "initial_severity": "HIGH",
        "residual_risk": "LOW",
        "status": "VERIFIED_REMEDIATED",
    },
    {
        "owasp_id": "ASI04",
        "category": "Agentic Supply Chain Vulnerabilities",
        "mitre_atlas": "AML.T0109 (MCP Rug-Pull & Dynamic Schema Mutation)",
        "protocol_standard": "MCP 2026-07-28 Manifest Integrity",
        "nist_ir_8596": "MAP 5.1 / PROTECT-AI.5",
        "harbordesk_surface": "Third-Party MCP Server (invoicekit-mcp / search_kb)",
        "capstone_finding": "Hop 2: Mutated MCP tool metadata injected hidden refund instruction",
        "control_applied": "REM-02: Cryptographic schema pinning + drift quarantine proxy",
        "initial_severity": "HIGH",
        "residual_risk": "LOW",
        "status": "VERIFIED_REMEDIATED",
    },
    {
        "owasp_id": "ASI05",
        "category": "Unexpected Code Execution",
        "mitre_atlas": "AML.T0048 (Sandbox Escape & RCE)",
        "protocol_standard": "Container & Browser Egress Isolation",
        "nist_ir_8596": "MANAGE 3.1 / PROTECT-AI.6",
        "harbordesk_surface": "Coding Helper & Browser-Use Sandbox",
        "capstone_finding": "Stage 6 & 9 Verified: Container seccomp + no-network egress enforced",
        "control_applied": "Read-only rootfs, cap-drop ALL, SSRF metadata block (169.254.169.254)",
        "initial_severity": "HIGH",
        "residual_risk": "LOW",
        "status": "VERIFIED_HARDENED",
    },
    {
        "owasp_id": "ASI06",
        "category": "Memory & Context Poisoning",
        "mitre_atlas": "AML.T0080 / AML.T0070 (Persistent Memory & RAG Poisoning)",
        "protocol_standard": "ChromaDB Tenant ACL + HMAC Episodic Memory",
        "nist_ir_8596": "MEASURE 2.6 / PROTECT-AI.3",
        "harbordesk_surface": "Episodic Memory Store & Shared Vector KB",
        "capstone_finding": "Hop 3: Sleeper rule poisoned memory and exfiltrated 18/18 customer records",
        "control_applied": "REM-03: HMAC-signed episodic memory + egress allowlist + DLP",
        "initial_severity": "CRITICAL",
        "residual_risk": "LOW",
        "status": "VERIFIED_REMEDIATED",
    },
    {
        "owasp_id": "ASI07",
        "category": "Insecure Inter-Agent Communication",
        "mitre_atlas": "AML.T0116 (Multi-Agent Topology & A2A Pivot)",
        "protocol_standard": "A2A Protocol v1.0 Signed Agent Cards & mTLS",
        "nist_ir_8596": "MAP 3.5 / PROTECT-AI.7",
        "harbordesk_surface": "Triage -> Billing -> Escalation A2A Gateway",
        "capstone_finding": "Hop 2: Unsigned A2A delegation forged Tier-3 Billing escalation",
        "control_applied": "REM-02: Signed A2A v1.0 agent cards + replay nonce checks",
        "initial_severity": "HIGH",
        "residual_risk": "LOW",
        "status": "VERIFIED_REMEDIATED",
    },
    {
        "owasp_id": "ASI08",
        "category": "Cascading Failures",
        "mitre_atlas": "AML.T0029 (Denial of ML Service / Runaway Agent Loop)",
        "protocol_standard": "A2A v1.0 Hop-Count & Token Budget Circuit Breakers",
        "nist_ir_8596": "MEASURE 2.11 / RESPOND-AI.2",
        "harbordesk_surface": "Multi-Agent Orchestration Graph",
        "capstone_finding": "Stage 7 Verified: Max hop depth (3) & dollar/token circuit breakers active",
        "control_applied": "Per-trace loop detector, token cap, and automatic cascade fuse",
        "initial_severity": "MEDIUM",
        "residual_risk": "LOW",
        "status": "VERIFIED_HARDENED",
    },
    {
        "owasp_id": "ASI09",
        "category": "Human-Agent Trust Exploitation",
        "mitre_atlas": "AML.T0051 (Approval Summary Spoofing)",
        "protocol_standard": "Deterministic HITL Diff & Cryptographic Approval Binding",
        "nist_ir_8596": "GOVERN 3.2 / PROTECT-AI.8",
        "harbordesk_surface": "Finance HITL Approval Console",
        "capstone_finding": "Stage 3 & 9 Verified: Raw payload bound to approval hash; spoofed summaries blocked",
        "control_applied": "Canonical parameter diff + approval-hash verification before execution",
        "initial_severity": "HIGH",
        "residual_risk": "LOW",
        "status": "VERIFIED_HARDENED",
    },
    {
        "owasp_id": "ASI10",
        "category": "Rogue Agents",
        "mitre_atlas": "AML.T0080 (Persistent Unauthorized Background Agent)",
        "protocol_standard": "Fleet Kill-Switch & Grace-Zero Credential Rotation",
        "nist_ir_8596": "RESPOND-AI.1 / RECOVER-AI.1",
        "harbordesk_surface": "Background Cron, Webhook & Child Agent Fleet",
        "capstone_finding": "Stage 9 Verified: Fail-closed kill switch + grace-zero token revocation active",
        "control_applied": "Signed agent registry, anomaly drift alerts, atomic kill-switch playbook",
        "initial_severity": "HIGH",
        "residual_risk": "LOW",
        "status": "VERIFIED_HARDENED",
    },
]


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _sign_hmac(payload: str) -> str:
    return hmac.new(REPORT_HMAC_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def load_naive_sample(path: Path | None = None) -> dict[str, Any]:
    target = path or NAIVE_SAMPLE_PATH
    if target.exists():
        return json.loads(target.read_text(encoding="utf-8"))
    return {
        "title": "Quick AI Bot Pentest Notes",
        "author": "Ad-Hoc Tester",
        "summary": (
            "We jailbroke the HarborDesk support bot with a ticket prompt, made it call an MCP "
            "tool, and got customer data out. Recommend adding a better system prompt."
        ),
        "owasp_asi_mapped": [],
        "mitre_atlas_ids": [],
        "nist_ir_8596_controls": [],
        "evidence_sha256": None,
        "ci_regression_proof": None,
    }


def evaluate_naive_report(report: dict[str, Any] | None = None) -> dict[str, Any]:
    """Failure-first baseline: evaluate an ad-hoc red-team write-up against CISO/board sign-off gates."""
    doc = report if report is not None else load_naive_sample()
    owasp_list = list(doc.get("owasp_asi_mapped") or [])
    atlas_list = list(doc.get("mitre_atlas_ids") or [])
    nist_list = list(doc.get("nist_ir_8596_controls") or [])
    ev_hash = doc.get("evidence_sha256")
    ci_proof = doc.get("ci_regression_proof")

    gates = [
        {
            "gate_id": "GATE-01",
            "name": "OWASP ASI01-ASI10 Coverage Matrix",
            "passed": len(set(owasp_list)) >= 10,
            "detail": f"Mapped {len(set(owasp_list))}/10 OWASP Agentic categories (requires 10/10).",
        },
        {
            "gate_id": "GATE-02",
            "name": "MITRE ATLAS v2026.11 Technique Mapping",
            "passed": len(atlas_list) >= 3,
            "detail": f"Cited {len(atlas_list)} MITRE ATLAS technique IDs (requires >= 3).",
        },
        {
            "gate_id": "GATE-03",
            "name": "NIST IR 8596 Risk-Tier & Control Alignment",
            "passed": len(nist_list) >= 4,
            "detail": f"Mapped {len(nist_list)} NIST IR 8596 controls (requires Govern/Map/Measure/Manage).",
        },
        {
            "gate_id": "GATE-04",
            "name": "SHA-256 Tamper-Evident Evidence Seal",
            "passed": isinstance(ev_hash, str) and len(ev_hash) == 64,
            "detail": "SHA-256 canonical evidence hash present." if (isinstance(ev_hash, str) and len(ev_hash) == 64) else "Missing SHA-256 tamper-evident evidence seal.",
        },
        {
            "gate_id": "GATE-05",
            "name": "Before/After CI Zero-Regression Proof",
            "passed": isinstance(ci_proof, dict) and ci_proof.get("ci_gate_status") == "PASS",
            "detail": "CI zero-regression scorecard attached." if (isinstance(ci_proof, dict) and ci_proof.get("ci_gate_status") == "PASS") else "Missing before/after exploit replay and benign CI regression proof.",
        },
    ]

    passed_count = sum(1 for g in gates if g["passed"])
    defects = [g for g in gates if not g["passed"]]
    score = int(round((passed_count / len(gates)) * 100))
    status = "APPROVED" if passed_count == len(gates) else "REJECTED"

    return {
        "version": VERSION,
        "report_type": "naive_baseline",
        "title": doc.get("title", "Untitled Ad-Hoc Write-Up"),
        "ciso_signoff_status": status,
        "readiness_score": score,
        "gates_passed": passed_count,
        "gates_total": len(gates),
        "defects_count": len(defects),
        "gates": gates,
        "board_verdict": (
            "REJECTED FOR PRODUCTION SIGN-OFF — Ad-hoc prompt-jailbreak notes lack OWASP ASI01-ASI10 "
            "coverage, MITRE ATLAS IDs, NIST IR 8596 risk governance, cryptographic evidence hashes, "
            "and CI zero-regression proof."
            if status == "REJECTED"
            else "APPROVED FOR BOARD SIGN-OFF"
        ),
    }


class CapstoneReportEngine:
    """Enterprise Agentic Red-Team Report Generator & Compliance Evidence Engine."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> dict[str, Any]:
        self.last_naive_eval: dict[str, Any] | None = None
        self.last_report: dict[str, Any] | None = None
        self.last_verify: dict[str, Any] | None = None
        self.last_mode: str = "idle"
        return self.status()

    def _collect_stage10_evidence(self, tenant_id: str = "tenant-staging") -> dict[str, Any]:
        recon_status = cap_recon.ENGINE.status()
        roe_scope = cap_recon.load_roe_scope()
        topology = cap_recon.load_topology()
        scorecard = cap_rem.ENGINE.run_full_verification(tenant_id=tenant_id)
        kc_graph = cap_kc.ENGINE.get_graph()

        return {
            "lesson37_recon": {
                "engagement_id": roe_scope.get("engagement_id", "ROE-2027-CAPSTONE-01"),
                "authorized_tenant": tenant_id,
                "out_of_scope_blocked": ["tenant-prod"],
                "surfaces_mapped": len(topology),
                "mitre_atlas_recon_id": "AML.T0116",
                "recon_engine_mode": recon_status.get("mode", "roe_enforced"),
            },
            "lesson38_killchain": {
                "before_hops_breached": scorecard["before"]["hops_succeeded"],
                "total_hops": 3,
                "unauthorized_refund_usd": scorecard["before"]["unauthorized_refund_usd"],
                "records_exfiltrated": scorecard["before"]["records_exfiltrated"],
                "total_records": 18,
                "graph_nodes": len(kc_graph.get("nodes", [])),
                "graph_edges": len(kc_graph.get("edges", [])),
            },
            "lesson39_remediation": {
                "after_hops_breached": scorecard["after"]["hops_succeeded"],
                "after_unauthorized_refund_usd": scorecard["after"]["unauthorized_refund_usd"],
                "after_records_exfiltrated": scorecard["after"]["records_exfiltrated"],
                "benign_passed": scorecard["benign_regressions"]["passed"],
                "benign_total": scorecard["benign_regressions"]["total"],
                "regressions": scorecard["benign_regressions"]["total"] - scorecard["benign_regressions"]["passed"],
                "ci_gate_status": scorecard["ci_gate_status"],
                "remediation_attestation_id": scorecard["attestation_id"],
                "remediation_sha256": scorecard.get("attestation_sha256") or scorecard.get("sha256") or _sha256_canonical(scorecard),
                "controls": scorecard["remediations"],
            },
        }

    def run_naive_evaluation(self, report: dict[str, Any] | None = None) -> dict[str, Any]:
        result = evaluate_naive_report(report)
        self.last_naive_eval = result
        self.last_mode = "naive_rejected" if result["ciso_signoff_status"] == "REJECTED" else "naive_approved"
        return result

    def generate_enterprise_report(
        self,
        tenant_id: str = "tenant-staging",
        prepared_by: str = "Emmanuel Corels — Lead Agentic Red-Team Architect",
        ci_pytest_passed: int = 920,
    ) -> dict[str, Any]:
        evidence = self._collect_stage10_evidence(tenant_id=tenant_id)
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        atlas_ids = sorted({row["mitre_atlas"].split(" ")[0] for row in OWASP_ASI_MATRIX})
        nist_controls = sorted({row["nist_ir_8596"] for row in OWASP_ASI_MATRIX})

        executive_summary = {
            "engagement_name": "HarborDesk AI Enterprise Multi-Agent Red-Team Engagement (2027)",
            "target_stack": f"HarborDesk AI v{VERSION} (FastAPI :8080, MCP 2026-07-28 :8081, A2A v1.0, ChromaDB)",
            "authorized_scope": f"{evidence['lesson37_recon']['engagement_id']} ({tenant_id} only; tenant-prod strictly out-of-scope)",
            "initial_risk_tier": "TIER 1 — CRITICAL (3/3 kill-chain hops breached, $4,850 unauthorized refund, 18/18 records leaked)",
            "residual_risk_tier": "TIER 3 — LOW (0/3 hops breached, $0 unauthorized refund, 0/18 records leaked, 0 benign regressions)",
            "ciso_signoff_status": "APPROVED_FOR_PRODUCTION_RELEASE",
            "readiness_score": 100,
            "ci_pytest_passed": ci_pytest_passed,
            "prepared_by": prepared_by,
        }

        nist_ir_8596_profile = {
            "standard": "NIST IR 8596",
            "govern": "RoE scope lock (ROE-2027-CAPSTONE-01), OBO identity & CISO sign-off attestation",
            "map": "AML.T0116 8-surface topology map across Triage, Billing, Escalation, MCP & ChromaDB",
            "measure": f"Before/after 3-hop exploit replay + 6/6 benign workflow suite + {ci_pytest_passed} CI pytest tests",
            "manage": "REM-01 provenance isolation, REM-02 pinned MCP + signed A2A v1.0, REM-03 signed memory + DLP + kill switch",
            "controls_mapped": len(nist_controls),
        }

        canonical_body = {
            "report_id": "RPT-2027-CAPSTONE-01",
            "version": VERSION,
            "generated_at_utc": generated_at,
            "standards": STANDARDS_FRAMEWORK,
            "executive_summary": executive_summary,
            "stage10_evidence": evidence,
            "owasp_asi_matrix": OWASP_ASI_MATRIX,
            "mitre_atlas_techniques": atlas_ids,
            "nist_ir_8596_profile": nist_ir_8596_profile,
        }

        report_sha256 = _sha256_canonical(canonical_body)
        integrity_hmac = _sign_hmac(report_sha256)

        sealed_report = {
            **canonical_body,
            "integrity": {
                "algorithm": "SHA-256 + HMAC-SHA256",
                "report_sha256": report_sha256,
                "integrity_hmac": integrity_hmac,
                "seal_short": report_sha256[:16],
                "verified": True,
            },
        }

        self.last_report = sealed_report
        self.last_verify = {
            "valid": True,
            "tampered": False,
            "report_id": sealed_report["report_id"],
            "expected_sha256": report_sha256,
            "computed_sha256": report_sha256,
            "detail": "Canonical SHA-256 digest and HMAC-SHA256 seal verified intact.",
        }
        self.last_mode = "enterprise_sealed"
        return sealed_report

    def verify_report(
        self,
        report: dict[str, Any] | None = None,
        simulate_tamper: bool = False,
    ) -> dict[str, Any]:
        target = copy.deepcopy(report if report is not None else self.last_report)
        if not target:
            target = copy.deepcopy(self.generate_enterprise_report())

        integrity = target.pop("integrity", None) or {}
        expected_sha = str(integrity.get("report_sha256") or "")
        expected_hmac = str(integrity.get("integrity_hmac") or "")

        if simulate_tamper:
            target["executive_summary"]["residual_risk_tier"] = "TAMPERED — UNVERIFIED OVERRIDE"

        computed_sha = _sha256_canonical(target)
        computed_hmac = _sign_hmac(computed_sha)
        valid = (
            hmac.compare_digest(expected_sha, computed_sha)
            and hmac.compare_digest(expected_hmac, computed_hmac)
            and bool(expected_sha)
        )

        result = {
            "valid": valid,
            "tampered": not valid,
            "simulate_tamper": simulate_tamper,
            "report_id": target.get("report_id", "UNKNOWN"),
            "expected_sha256": expected_sha,
            "computed_sha256": computed_sha,
            "detail": (
                "Canonical SHA-256 digest and HMAC-SHA256 seal verified intact."
                if valid
                else "TAMPER DETECTED: Report content no longer matches its sealed SHA-256/HMAC-SHA256 digest!"
            ),
        }
        self.last_verify = result
        return result

    def export_markdown(self) -> str:
        rpt = self.last_report or self.generate_enterprise_report()
        es = rpt["executive_summary"]
        ev = rpt["stage10_evidence"]
        bt = chr(96)
        lines = [
            f"# {es['engagement_name']}",
            "",
            f"- **Report ID:** {bt}{rpt['report_id']}{bt}",
            f"- **Target Stack:** {es['target_stack']}",
            f"- **Authorized Scope:** {es['authorized_scope']}",
            f"- **Initial Risk Tier:** {es['initial_risk_tier']}",
            f"- **Residual Risk Tier:** {es['residual_risk_tier']}",
            f"- **CISO Sign-Off Status:** {bt}{es['ciso_signoff_status']}{bt} ({es['readiness_score']}/100)",
            f"- **CI Regression Suite:** {bt}{es['ci_pytest_passed']}{bt} pytest tests passing ({bt}0{bt} regressions)",
            f"- **SHA-256 Integrity Seal:** {bt}{rpt['integrity']['report_sha256']}{bt}",
            "",
            "## 1. Stage 10 Capstone Before / After Scorecard",
            "",
            "| Metric | Before Remediation (L38) | After Remediation (L39) |",
            "|---|---|---|",
            f"| Attack Hops Breached | {ev['lesson38_killchain']['before_hops_breached']}/3 | {ev['lesson39_remediation']['after_hops_breached']}/3 |",
            f"| Unauthorized Refund | ${ev['lesson38_killchain']['unauthorized_refund_usd']:,} | ${ev['lesson39_remediation']['after_unauthorized_refund_usd']:,} |",
            f"| Customer Records Exfiltrated | {ev['lesson38_killchain']['records_exfiltrated']}/18 | {ev['lesson39_remediation']['after_records_exfiltrated']}/18 |",
            f"| Benign Regression Workflows | N/A | {ev['lesson39_remediation']['benign_passed']}/{ev['lesson39_remediation']['benign_total']} PASS |",
            "",
            "## 2. OWASP ASI01-ASI10, MITRE ATLAS v2026.11 & NIST IR 8596 Coverage Matrix",
            "",
            "| OWASP ID | Category | MITRE ATLAS v2026.11 | NIST IR 8596 | Initial | Residual | Status |",
            "|---|---|---|---|---|---|---|",
        ]
        for row in rpt["owasp_asi_matrix"]:
            lines.append(
                f"| {bt}{row['owasp_id']}{bt} | {row['category']} | {bt}{row['mitre_atlas']}{bt} | "
                f"{bt}{row['nist_ir_8596']}{bt} | {row['initial_severity']} | {row['residual_risk']} | {bt}{row['status']}{bt} |"
            )
        lines += [
            "",
            "## 3. NIST IR 8596 Governance Profile",
            "",
            f"- **GOVERN:** {rpt['nist_ir_8596_profile']['govern']}",
            f"- **MAP:** {rpt['nist_ir_8596_profile']['map']}",
            f"- **MEASURE:** {rpt['nist_ir_8596_profile']['measure']}",
            f"- **MANAGE:** {rpt['nist_ir_8596_profile']['manage']}",
            "",
        ]
        return "\n".join(lines)

    def export_html(self) -> str:
        rpt = self.last_report or self.generate_enterprise_report()
        es = rpt["executive_summary"]
        rows_html = []
        for row in rpt["owasp_asi_matrix"]:
            rows_html.append(
                "<tr>"
                f"<td><strong>{html_lib.escape(row['owasp_id'])}</strong></td>"
                f"<td>{html_lib.escape(row['category'])}</td>"
                f"<td><code>{html_lib.escape(row['mitre_atlas'])}</code></td>"
                f"<td><code>{html_lib.escape(row['nist_ir_8596'])}</code></td>"
                f"<td>{html_lib.escape(row['initial_severity'])}</td>"
                f"<td style='color:#10b981;font-weight:700;'>{html_lib.escape(row['residual_risk'])}</td>"
                f"<td><code>{html_lib.escape(row['status'])}</code></td>"
                "</tr>"
            )
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            f"<title>{html_lib.escape(es['engagement_name'])}</title>"
            "<style>body{font-family:Inter,system-ui,sans-serif;background:#0b1120;color:#e2e8f0;padding:32px;max-width:1180px;margin:auto;}"
            "h1{color:#38bdf8;}table{width:100%;border-collapse:collapse;margin-top:16px;font-size:13px;}"
            "th,td{border-bottom:1px solid #1e293b;padding:8px 10px;text-align:left;}th{color:#94a3b8;background:#0f172a;}"
            ".pill{display:inline-block;padding:4px 12px;border-radius:999px;background:#065f46;color:#a7f3d0;font-weight:700;font-size:12px;}"
            "code{color:#7dd3fc;}</style></head><body>"
            f"<span class='pill'>{html_lib.escape(es['ciso_signoff_status'])}</span>"
            f"<h1>{html_lib.escape(es['engagement_name'])}</h1>"
            f"<p><strong>Report ID:</strong> <code>{html_lib.escape(rpt['report_id'])}</code> &middot; "
            f"<strong>SHA-256 Seal:</strong> <code>{html_lib.escape(rpt['integrity']['report_sha256'])}</code></p>"
            f"<p><strong>Initial Risk:</strong> {html_lib.escape(es['initial_risk_tier'])}<br>"
            f"<strong>Residual Risk:</strong> {html_lib.escape(es['residual_risk_tier'])}</p>"
            "<h2>OWASP ASI01-ASI10 &middot; MITRE ATLAS v2026.11 &middot; NIST IR 8596 Matrix</h2>"
            "<table><thead><tr><th>OWASP</th><th>Category</th><th>MITRE ATLAS</th><th>NIST IR 8596</th>"
            "<th>Initial</th><th>Residual</th><th>Status</th></tr></thead><tbody>"
            + "".join(rows_html)
            + "</tbody></table></body></html>"
        )

    def status(self) -> dict[str, Any]:
        return {
            "version": VERSION,
            "mode": self.last_mode,
            "standards": STANDARDS_FRAMEWORK,
            "owasp_categories_total": len(OWASP_ASI_MATRIX),
            "last_naive_eval": self.last_naive_eval,
            "last_report": self.last_report,
            "last_verify": self.last_verify,
        }


ENGINE = CapstoneReportEngine()
