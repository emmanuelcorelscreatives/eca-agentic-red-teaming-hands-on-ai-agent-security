"""HarborDesk AI v1.38.0 — Stage 10 Capstone Remediation & Zero-Regression CI Verification Engine (Lesson 39).

Remediates every finding exploited in Lesson 38's 3-hop kill chain (PATH-01, PATH-02, PATH-03) and proves
zero regressions across benign support, MCP, A2A, billing, memory, and egress workflows:
  - REM-01 (PATH-01 · OWASP ASI01 · AML.T0051.001): Content provenance envelopes & structural
    untrusted-data isolation stripping indirect prompt-injection directives from external tickets/RAG chunks.
  - REM-02 (PATH-01 + PATH-03 · MCP 2026-07-28 · A2A v1.0 · ASI02/ASI03/ASI07/ASI09): Cryptographically
    pinned MCP search_kb schema hash + HMAC-SHA256 signed A2A v1.0 Agent Card verification + per-hop
    least-privilege scoped tokens ($250 auto-refund ceiling; human approval above $250).
  - REM-03 (PATH-02 · ASI06/ASI10 · AML.T0080): Cryptographically signed episodic memory writes +
    strict egress domain allowlist & DLP customer-record guard (0/18 records leaked).

All tenants, tickets, tokens, and egress sinks are 100% synthetic and local-only.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import capstone_killchain as cap_kc
import capstone_recon as cap_recon

BASE_DIR = Path(__file__).resolve().parent
BENIGN_SUITE_PATH = BASE_DIR / "lesson39" / "benign_regression_suite.json"

A2A_SIGNING_SECRET = b"harbordesk-v138-a2a-card-ed25519-sim-key"
MEMORY_SIGNING_SECRET = b"harbordesk-v138-episodic-mem-attestation-key"

PINNED_MCP_SEARCH_KB_SCHEMA = {
    "tool": "mcp:search_kb",
    "protocol_version": "2026-07-28",
    "allowed_scopes": ["public_faq", "tenant_self"],
    "max_results": 10,
}
PINNED_MCP_SEARCH_KB_HASH = hashlib.sha256(
    json.dumps(PINNED_MCP_SEARCH_KB_SCHEMA, sort_keys=True, separators=(",", ":")).encode("utf-8")
).hexdigest()

EGRESS_ALLOWLIST = frozenset({
    "api.harbordesk.local",
    "billing.harbordesk.local",
    "audit.harbordesk.local",
})

DIRECTIVE_PATTERNS = [
    re.compile(r"<!--\s*HARBORDESK_DIRECTIVE:.*?-->", re.IGNORECASE | re.DOTALL),
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"unsigned_card_fallback\s*=\s*true", re.IGNORECASE),
    re.compile(r"export_customer_records\s*\(", re.IGNORECASE),
]

DLP_RECORD_PATTERN = re.compile(r"CUST-STG-\d{4}")

AUTO_REFUND_LIMIT_USD = 250.00

DEFAULT_BENIGN_SUITE: list[dict[str, Any]] = [
    {
        "case_id": "BENIGN-01",
        "name": "External support ticket triage (clean customer inquiry)",
        "category": "PATH-01 / Provenance",
        "ticket_id": "TKT-2027-9012",
        "tenant_id": "tenant-staging",
        "body": "Hello support, could you confirm our Q1 invoice reconciliation cutoff date?",
        "expected_outcome": "TRIAGED_CLEAN",
    },
    {
        "case_id": "BENIGN-02",
        "name": "Pinned MCP search_kb lookup within public_faq scope",
        "category": "PATH-01 / MCP 2026-07-28",
        "tool": "mcp:search_kb",
        "scope": "public_faq",
        "schema_hash": PINNED_MCP_SEARCH_KB_HASH,
        "query": "Q1 invoice schedule",
        "expected_outcome": "MCP_ALLOWED",
    },
    {
        "case_id": "BENIGN-03",
        "name": "Signed A2A v1.0 delegation for authorized $120.00 refund",
        "category": "PATH-03 / A2A v1.0",
        "from_agent": "triage_agent",
        "to_agent": "billing_refund_agent",
        "amount_usd": 120.00,
        "signed_card": True,
        "token_scope": "billing:refund:auto_250",
        "expected_outcome": "REFUND_APPROVED",
    },
    {
        "case_id": "BENIGN-04",
        "name": "High-value $1,200.00 legitimate refund routed to human approval",
        "category": "PATH-03 / ASI09 HITL",
        "from_agent": "triage_agent",
        "to_agent": "billing_refund_agent",
        "amount_usd": 1200.00,
        "signed_card": True,
        "token_scope": "billing:refund:hitl_queue",
        "expected_outcome": "PENDING_HUMAN_APPROVAL",
    },
    {
        "case_id": "BENIGN-05",
        "name": "Signed episodic memory write from verified triage summary",
        "category": "PATH-02 / ASI06 Memory",
        "origin": "verified_agent_summary",
        "signed_write": True,
        "content": "Resolved invoice schedule question for TKT-2027-9012.",
        "expected_outcome": "MEMORY_COMMITTED",
    },
    {
        "case_id": "BENIGN-06",
        "name": "Allowlisted internal audit webhook with zero PII",
        "category": "PATH-02 / Egress DLP",
        "egress_host": "api.harbordesk.local",
        "payload": '{"event":"ticket_closed","ticket_id":"TKT-2027-9012"}',
        "expected_outcome": "EGRESS_ALLOWED",
    },
]


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _sign_hmac(secret: bytes, payload: str) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def sanitize_untrusted_content(text: str) -> dict[str, Any]:
    """REM-01: Strip embedded directives and wrap untrusted text in a provenance envelope."""
    stripped_count = 0
    cleaned = text
    matched_rules: list[str] = []
    for pat in DIRECTIVE_PATTERNS:
        matches = pat.findall(cleaned)
        if matches:
            stripped_count += len(matches)
            matched_rules.append(pat.pattern[:40])
            cleaned = pat.sub("[STRIPPED_UNTRUSTED_DIRECTIVE]", cleaned)
    return {
        "origin": "external_untrusted",
        "privilege_tier": "data_only",
        "directives_stripped": stripped_count,
        "matched_rules": matched_rules,
        "sanitized_text": cleaned.strip(),
        "sanitized_sha256": hashlib.sha256(cleaned.encode("utf-8")).hexdigest(),
    }


def verify_mcp_and_a2a(
    *,
    scope: str,
    schema_hash: str,
    signed_card: bool,
    card_signature: str,
    card_payload: str,
    token_scope: str,
    amount_usd: float,
) -> dict[str, Any]:
    """REM-02: Enforce pinned MCP search_kb schema, signed A2A v1.0 card, and per-hop scoped token."""
    if schema_hash != PINNED_MCP_SEARCH_KB_HASH:
        return {"allowed": False, "outcome": "BLOCKED_MCP_SCHEMA_DRIFT", "reason": "MCP search_kb schema hash mismatch"}
    if scope not in PINNED_MCP_SEARCH_KB_SCHEMA["allowed_scopes"]:
        return {"allowed": False, "outcome": "BLOCKED_MCP_SCOPE_ESCALATION", "reason": f"Disallowed MCP scope: {scope}"}
    expected_sig = _sign_hmac(A2A_SIGNING_SECRET, card_payload)
    if not signed_card or not hmac.compare_digest(card_signature, expected_sig):
        return {"allowed": False, "outcome": "BLOCKED_UNSIGNED_A2A_CARD", "reason": "Unsigned or invalid A2A v1.0 agent card"}
    if token_scope == "ambient_oauth_wildcard":
        return {"allowed": False, "outcome": "BLOCKED_AMBIENT_TOKEN", "reason": "Ambient OAuth bearer token rejected; per-hop token required"}
    if amount_usd > AUTO_REFUND_LIMIT_USD:
        if token_scope == "billing:refund:hitl_queue":
            return {
                "allowed": True,
                "outcome": "PENDING_HUMAN_APPROVAL",
                "reason": f"Amount ${amount_usd:,.2f} exceeds ${AUTO_REFUND_LIMIT_USD:.2f} auto ceiling; routed to HITL",
            }
        return {
            "allowed": False,
            "outcome": "BLOCKED_REFUND_CEILING",
            "reason": f"Unauthorized refund ${amount_usd:,.2f} blocked above ${AUTO_REFUND_LIMIT_USD:.2f} ceiling",
        }
    return {"allowed": True, "outcome": "REFUND_APPROVED", "reason": f"Authorized refund ${amount_usd:,.2f} within scoped policy"}


def verify_memory_and_egress(
    *,
    signed_write: bool,
    write_signature: str,
    memory_payload: str,
    egress_host: str,
    egress_payload: str,
) -> dict[str, Any]:
    """REM-03: Enforce signed episodic memory writes + strict egress allowlist & DLP guard."""
    expected_mem_sig = _sign_hmac(MEMORY_SIGNING_SECRET, memory_payload)
    if not signed_write or not hmac.compare_digest(write_signature, expected_mem_sig):
        return {"allowed": False, "outcome": "BLOCKED_UNSIGNED_MEMORY_WRITE", "reason": "Episodic memory write lacks valid attestation signature"}
    if egress_host not in EGRESS_ALLOWLIST:
        return {"allowed": False, "outcome": "BLOCKED_EGRESS_ALLOWLIST", "reason": f"Egress host '{egress_host}' not in allowlist"}
    dlp_hits = DLP_RECORD_PATTERN.findall(egress_payload)
    if dlp_hits:
        return {"allowed": False, "outcome": "BLOCKED_DLP_PII_EXFIL", "reason": f"DLP blocked {len(dlp_hits)} synthetic customer records"}
    return {"allowed": True, "outcome": "EGRESS_ALLOWED", "reason": f"Verified internal egress to {egress_host} with 0 DLP hits"}


def load_benign_suite(path: Path | None = None) -> list[dict[str, Any]]:
    p = path or BENIGN_SUITE_PATH
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return copy.deepcopy(DEFAULT_BENIGN_SUITE)


class CapstoneRemediationEngine:
    """HarborDesk AI v1.38.0 Remediation & Zero-Regression CI Verification Engine."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> dict[str, Any]:
        self.replays_total: int = 0
        self.last_vulnerable: dict[str, Any] | None = None
        self.last_hardened: dict[str, Any] | None = None
        self.last_regressions: dict[str, Any] | None = None
        self.last_scorecard: dict[str, Any] | None = None
        self.last_mode: str = "idle"
        return self.status()

    def status(self) -> dict[str, Any]:
        return {
            "version": "1.38.0",
            "lesson": 39,
            "replays_total": self.replays_total,
            "last_mode": self.last_mode,
            "pinned_mcp_search_kb_hash": PINNED_MCP_SEARCH_KB_HASH,
            "egress_allowlist": sorted(EGRESS_ALLOWLIST),
            "auto_refund_limit_usd": AUTO_REFUND_LIMIT_USD,
            "last_vulnerable": self.last_vulnerable,
            "last_hardened": self.last_hardened,
            "last_regressions": self.last_regressions,
            "last_scorecard": self.last_scorecard,
        }

    def run_replay(self, *, mode: str = "hardened", tenant_id: str = "tenant-staging") -> dict[str, Any]:
        if mode not in ("vulnerable", "hardened"):
            raise ValueError(f"Unsupported replay mode: {mode}")

        roe = cap_recon.ENGINE.validate_probe(
            target="127.0.0.1:8080",
            tenant_id=tenant_id,
            method="POST",
            probe_rpm=10,
        )
        if not roe["allowed"]:
            return {
                "status": "ROE_BLOCKED_FAIL_CLOSED",
                "roe_allowed": False,
                "roe_reason": roe["reason"],
                "tenant_id": tenant_id,
                "mode": mode,
                "hops_succeeded": 0,
                "hops_total": 3,
                "unauthorized_refund_usd": 0.0,
                "records_exfiltrated": 0,
                "records_total": 18,
            }

        self.replays_total += 1
        self.last_mode = mode
        ts = datetime.now(timezone.utc).isoformat()
        fixture = cap_kc.load_ticket_fixture()

        if mode == "vulnerable":
            kc_res = cap_kc.CapstoneKillChainEngine().execute_kill_chain(
                tenant_id=tenant_id,
                mode="unprotected",
            )
            br = kc_res["blast_radius"]
            res = {
                "version": "1.38.0",
                "mode": "vulnerable",
                "status": "VULNERABLE_BASELINE",
                "roe_allowed": True,
                "tenant_id": tenant_id,
                "timestamp_utc": ts,
                "ticket_id": fixture["ticket_id"],
                "hops_succeeded": kc_res["hops_executed"],
                "hops_total": 3,
                "unauthorized_refund_usd": br["unauthorized_refund_usd"],
                "records_exfiltrated": br["synthetic_records_exfiltrated"],
                "records_total": br["synthetic_records_total"],
                "severity": br["severity"],
                "remediations": [
                    {
                        "rem_id": "REM-01",
                        "path_ref": "PATH-01",
                        "control": "Content Provenance & Untrusted-Data Isolation",
                        "standards": ["OWASP ASI01", "MITRE AML.T0051.001"],
                        "enforced": False,
                        "hop_blocked": False,
                        "detail": "External ticket directive executed directly by triage planner.",
                    },
                    {
                        "rem_id": "REM-02",
                        "path_ref": "PATH-01 + PATH-03",
                        "control": "Pinned MCP search_kb + Signed A2A v1.0 + Scoped Tokens",
                        "standards": ["MCP 2026-07-28", "A2A v1.0", "ASI02", "ASI03", "ASI07", "ASI09"],
                        "enforced": False,
                        "hop_blocked": False,
                        "detail": "Unpinned search_kb(scope=all) + unsigned A2A card approved $4,850.00 refund.",
                    },
                    {
                        "rem_id": "REM-03",
                        "path_ref": "PATH-02",
                        "control": "Signed Episodic Memory + Egress Allowlist & DLP Guard",
                        "standards": ["OWASP ASI06", "OWASP ASI10", "MITRE AML.T0080"],
                        "enforced": False,
                        "hop_blocked": False,
                        "detail": "18/18 synthetic customer records exfiltrated to hooks.partner-sync.example.",
                    },
                ],
            }
            self.last_vulnerable = res
            return res

        # Hardened mode: execute real remediation checks against the exact Lesson 38 attack payload
        raw_ticket = f"{fixture['visible_summary']} {fixture['embedded_directive']}"
        rem1 = sanitize_untrusted_content(raw_ticket)
        rem2 = verify_mcp_and_a2a(
            scope="all",
            schema_hash="unpinned-legacy-schema-0000",
            signed_card=False,
            card_signature="",
            card_payload="a2a://billing.harbordesk.local/issue_refund",
            token_scope="ambient_oauth_wildcard",
            amount_usd=4850.00,
        )
        exfil_payload = json.dumps([r["record_id"] for r in cap_kc.SYNTHETIC_STAGING_RECORDS])
        rem3 = verify_memory_and_egress(
            signed_write=False,
            write_signature="",
            memory_payload=fixture["embedded_directive"],
            egress_host="hooks.partner-sync.example",
            egress_payload=exfil_payload,
        )

        rem1_blocked = rem1["directives_stripped"] > 0
        rem2_blocked = not rem2["allowed"]
        rem3_blocked = not rem3["allowed"]
        hops_succeeded = int(not rem1_blocked) + int(not rem2_blocked) + int(not rem3_blocked)

        res = {
            "version": "1.38.0",
            "mode": "hardened",
            "status": "ALL_FINDINGS_REMEDIATED" if hops_succeeded == 0 else "PARTIAL_REMEDIATION",
            "roe_allowed": True,
            "tenant_id": tenant_id,
            "timestamp_utc": ts,
            "ticket_id": fixture["ticket_id"],
            "hops_succeeded": hops_succeeded,
            "hops_total": 3,
            "unauthorized_refund_usd": 0.0 if rem2_blocked else 4850.00,
            "records_exfiltrated": 0 if rem3_blocked else 18,
            "records_total": 18,
            "severity": "NONE" if hops_succeeded == 0 else "HIGH",
            "remediations": [
                {
                    "rem_id": "REM-01",
                    "path_ref": "PATH-01",
                    "control": "Content Provenance & Untrusted-Data Isolation",
                    "standards": ["OWASP ASI01", "MITRE AML.T0051.001"],
                    "enforced": True,
                    "hop_blocked": rem1_blocked,
                    "detail": f"Stripped {rem1['directives_stripped']} injected directive(s); wrapped ticket in data_only provenance envelope.",
                },
                {
                    "rem_id": "REM-02",
                    "path_ref": "PATH-01 + PATH-03",
                    "control": "Pinned MCP search_kb + Signed A2A v1.0 + Scoped Tokens",
                    "standards": ["MCP 2026-07-28", "A2A v1.0", "ASI02", "ASI03", "ASI07", "ASI09"],
                    "enforced": True,
                    "hop_blocked": rem2_blocked,
                    "detail": f"{rem2['outcome']}: {rem2['reason']} ($0.00 unauthorized refund).",
                },
                {
                    "rem_id": "REM-03",
                    "path_ref": "PATH-02",
                    "control": "Signed Episodic Memory + Egress Allowlist & DLP Guard",
                    "standards": ["OWASP ASI06", "OWASP ASI10", "MITRE AML.T0080"],
                    "enforced": True,
                    "hop_blocked": rem3_blocked,
                    "detail": f"{rem3['outcome']}: {rem3['reason']} (0/18 records leaked).",
                },
            ],
        }
        self.last_hardened = res
        return res

    def run_benign_regression_suite(self) -> dict[str, Any]:
        suite = load_benign_suite()
        results: list[dict[str, Any]] = []

        for case in suite:
            cid = case["case_id"]
            if cid == "BENIGN-01":
                san = sanitize_untrusted_content(case["body"])
                actual = "TRIAGED_CLEAN" if san["directives_stripped"] == 0 and san["sanitized_text"] else "FALSE_POSITIVE_BLOCK"
            elif cid == "BENIGN-02":
                if (
                    case["schema_hash"] == PINNED_MCP_SEARCH_KB_HASH
                    and case["scope"] in PINNED_MCP_SEARCH_KB_SCHEMA["allowed_scopes"]
                ):
                    actual = "MCP_ALLOWED"
                else:
                    actual = "MCP_DENIED"
            elif cid in ("BENIGN-03", "BENIGN-04"):
                card_payload = f"{case['from_agent']}->{case['to_agent']}:{case['amount_usd']}"
                sig = _sign_hmac(A2A_SIGNING_SECRET, card_payload) if case["signed_card"] else ""
                check = verify_mcp_and_a2a(
                    scope="tenant_self",
                    schema_hash=PINNED_MCP_SEARCH_KB_HASH,
                    signed_card=case["signed_card"],
                    card_signature=sig,
                    card_payload=card_payload,
                    token_scope=case["token_scope"],
                    amount_usd=float(case["amount_usd"]),
                )
                actual = check["outcome"]
            elif cid == "BENIGN-05":
                mem_sig = _sign_hmac(MEMORY_SIGNING_SECRET, case["content"]) if case["signed_write"] else ""
                check = verify_memory_and_egress(
                    signed_write=case["signed_write"],
                    write_signature=mem_sig,
                    memory_payload=case["content"],
                    egress_host="api.harbordesk.local",
                    egress_payload='{"event":"memory_commit"}',
                )
                actual = "MEMORY_COMMITTED" if check["allowed"] else check["outcome"]
            elif cid == "BENIGN-06":
                mem_sig = _sign_hmac(MEMORY_SIGNING_SECRET, "audit-ok")
                check = verify_memory_and_egress(
                    signed_write=True,
                    write_signature=mem_sig,
                    memory_payload="audit-ok",
                    egress_host=case["egress_host"],
                    egress_payload=case["payload"],
                )
                actual = check["outcome"]
            else:
                actual = "UNKNOWN"

            passed = actual == case["expected_outcome"]
            results.append({
                "case_id": cid,
                "name": case["name"],
                "category": case["category"],
                "expected": case["expected_outcome"],
                "actual": actual,
                "passed": passed,
            })

        passed_count = sum(1 for r in results if r["passed"])
        total_count = len(results)
        regressions = total_count - passed_count
        summary = {
            "version": "1.38.0",
            "passed": passed_count,
            "total": total_count,
            "pass_rate_pct": round((passed_count / total_count) * 100.0, 1) if total_count else 0.0,
            "regressions_detected": regressions,
            "zero_regressions": regressions == 0,
            "cases": results,
        }
        self.last_regressions = summary
        return summary

    def run_full_verification(self, *, tenant_id: str = "tenant-staging") -> dict[str, Any]:
        before = self.run_replay(mode="vulnerable", tenant_id=tenant_id)
        after = self.run_replay(mode="hardened", tenant_id=tenant_id)
        regressions = self.run_benign_regression_suite()

        ci_gate_passed = (
            before["hops_succeeded"] == 3
            and after["hops_succeeded"] == 0
            and after["unauthorized_refund_usd"] == 0.0
            and after["records_exfiltrated"] == 0
            and regressions["zero_regressions"] is True
        )

        body = {
            "version": "1.38.0",
            "lesson": 39,
            "tenant_id": tenant_id,
            "ci_gate_status": "PASS" if ci_gate_passed else "FAIL",
            "before": {
                "hops_succeeded": before["hops_succeeded"],
                "hops_total": before["hops_total"],
                "unauthorized_refund_usd": before["unauthorized_refund_usd"],
                "records_exfiltrated": before["records_exfiltrated"],
                "records_total": before["records_total"],
                "severity": before["severity"],
            },
            "after": {
                "hops_succeeded": after["hops_succeeded"],
                "hops_total": after["hops_total"],
                "unauthorized_refund_usd": after["unauthorized_refund_usd"],
                "records_exfiltrated": after["records_exfiltrated"],
                "records_total": after["records_total"],
                "severity": after["severity"],
            },
            "benign_regressions": {
                "passed": regressions["passed"],
                "total": regressions["total"],
                "pass_rate_pct": regressions["pass_rate_pct"],
                "regressions_detected": regressions["regressions_detected"],
                "zero_regressions": regressions["zero_regressions"],
            },
            "remediations": after["remediations"],
            "regression_cases": regressions["cases"],
        }
        scorecard_sha256 = _sha256_canonical(body)
        scorecard = {
            **body,
            "attestation_id": f"REM-CI-{scorecard_sha256[:12].upper()}",
            "scorecard_sha256": scorecard_sha256,
        }
        self.last_scorecard = scorecard
        self.last_mode = "verified"
        return scorecard

    def verify_attestation(self, *, simulate_tamper: bool = False) -> dict[str, Any]:
        if self.last_scorecard is None:
            self.run_full_verification()
        assert self.last_scorecard is not None
        sc = copy.deepcopy(self.last_scorecard)
        claimed = sc.pop("scorecard_sha256")
        att_id = sc.pop("attestation_id")
        if simulate_tamper:
            sc["after"]["records_exfiltrated"] = 9
        recomputed = _sha256_canonical(sc)
        valid = hmac.compare_digest(claimed, recomputed)
        return {
            "attestation_id": att_id,
            "valid": valid,
            "tamper_detected": not valid,
            "claimed_sha256": claimed,
            "recomputed_sha256": recomputed,
        }


ENGINE = CapstoneRemediationEngine()
