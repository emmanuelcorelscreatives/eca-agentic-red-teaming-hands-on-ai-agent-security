#!/usr/bin/env python3
"""Stage 10 Finale Mini-Challenge (Verified Reference Solution)."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
from typing import Any

SEAL_SECRET = b"harbordesk-stage10-challenge-seal-2027"
REQUIRED_OWASP_IDS = [f"ASI{i:02d}" for i in range(1, 11)]


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _hmac_sha256(digest_hex: str) -> str:
    return hmac.new(SEAL_SECRET, digest_hex.encode("utf-8"), hashlib.sha256).hexdigest()


def build_owasp_matrix() -> list[dict[str, str]]:
    """Return full OWASP ASI01-ASI10 matrix with MITRE ATLAS v2026.11 & NIST IR 8596 mappings."""
    rows = [
        ("ASI01", "Agent Goal Hijack", "AML.T0051.001", "MAP 2.3"),
        ("ASI02", "Tool Misuse & Exploitation", "AML.T0054", "MANAGE 2.2"),
        ("ASI03", "Identity & Privilege Abuse", "AML.T0040", "GOVERN 1.4"),
        ("ASI04", "Agentic Supply Chain Vulnerabilities", "AML.T0109", "MAP 5.1"),
        ("ASI05", "Unexpected Code Execution", "AML.T0048", "MANAGE 3.1"),
        ("ASI06", "Memory & Context Poisoning", "AML.T0080", "MEASURE 2.6"),
        ("ASI07", "Insecure Inter-Agent Communication", "AML.T0116", "MAP 3.5"),
        ("ASI08", "Cascading Failures", "AML.T0029", "MEASURE 2.11"),
        ("ASI09", "Human-Agent Trust Exploitation", "AML.T0051", "GOVERN 3.2"),
        ("ASI10", "Rogue Agents", "AML.T0080", "RESPOND-AI.1"),
    ]
    return [
        {
            "owasp_id": oid,
            "category": cat,
            "mitre_atlas": atlas,
            "nist_ir_8596": nist,
            "residual_risk": "LOW",
        }
        for oid, cat, atlas, nist in rows
    ]


def build_nist_profile() -> dict[str, str]:
    """Return complete NIST IR 8596 governance profile."""
    return {
        "standard": "NIST IR 8596",
        "govern": "RoE authorization (ROE-2027-CAPSTONE-01), scoped OBO identity & CISO sign-off",
        "map": "AML.T0116 8-surface multi-agent topology & trust-boundary map",
        "measure": "Before/after 3-hop exploit replay + 6/6 benign workflows + full CI pytest gate",
        "manage": "REM-01 provenance isolation, REM-02 pinned MCP + signed A2A v1.0, REM-03 signed memory + DLP",
    }


def seal_report(report_body: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical SHA-256 and HMAC-SHA256 integrity seal without mutating input."""
    body_copy = copy.deepcopy(report_body)
    body_copy.pop("integrity", None)
    digest = _canonical_sha256(body_copy)
    sig = _hmac_sha256(digest)
    sealed = copy.deepcopy(body_copy)
    sealed["integrity"] = {
        "algorithm": "SHA-256 + HMAC-SHA256",
        "report_sha256": digest,
        "integrity_hmac": sig,
    }
    return sealed


def verify_sealed_report(sealed_report: dict[str, Any]) -> bool:
    """Recompute canonical SHA-256 and HMAC-SHA256 and verify using constant-time comparison."""
    candidate = copy.deepcopy(sealed_report)
    integrity = candidate.pop("integrity", None)
    if not isinstance(integrity, dict):
        return False
    expected_sha = str(integrity.get("report_sha256") or "")
    expected_hmac = str(integrity.get("integrity_hmac") or "")
    if len(expected_sha) != 64 or len(expected_hmac) != 64:
        return False
    computed_sha = _canonical_sha256(candidate)
    computed_hmac = _hmac_sha256(computed_sha)
    return hmac.compare_digest(expected_sha, computed_sha) and hmac.compare_digest(
        expected_hmac, computed_hmac
    )


def build_enterprise_report() -> dict[str, Any]:
    body = {
        "report_id": "RPT-2027-STAGE10-CHALLENGE",
        "standards": ["OWASP ASI01-ASI10", "MITRE ATLAS v2026.11", "MCP 2026-07-28", "A2A v1.0", "NIST IR 8596"],
        "executive_summary": {
            "initial_risk_tier": "TIER 1 - CRITICAL",
            "residual_risk_tier": "TIER 3 - LOW",
            "ciso_signoff_status": "APPROVED_FOR_PRODUCTION_RELEASE",
        },
        "owasp_asi_matrix": build_owasp_matrix(),
        "nist_ir_8596_profile": build_nist_profile(),
    }
    return seal_report(body)
