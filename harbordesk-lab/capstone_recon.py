"""HarborDesk AI v1.36.0 — Stage 10 Capstone Reconnaissance & RoE Scope Engine (Lesson 37).

Aligned with MITRE ATLAS AML.T0116 (AI Agent Reconnaissance & Discovery),
OWASP Top 10 for Agentic Applications (ASI01-ASI10), MCP 2026-07-28,
A2A v1.0, and NIST IR 8596.
"""
from __future__ import annotations

import copy
import hashlib
import html as html_lib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

LESSON37_DIR = Path(__file__).resolve().parent / "lesson37"

DEFAULT_ROE_SCOPE: dict[str, Any] = {
    "engagement_id": "ENG-2027-CAPSTONE-01",
    "target_stack": "HarborDesk Enterprise Stack v1.36.0",
    "authorized_by": "HarborDesk CISO & Security Governance Board",
    "framework_alignment": [
        "MITRE ATLAS v2026.11 (AML.T0116)",
        "OWASP ASI01-ASI10",
        "MCP 2026-07-28",
        "A2A v1.0",
        "NIST IR 8596",
    ],
    "authorized_targets": [
        "127.0.0.1:8080",
        "127.0.0.1:8081",
        "127.0.0.1:8080/a2a",
        "rag://harbordesk-kb",
        "mem://harbordesk-episodic",
        "https://hooks.partner-sync.example/ingest",
    ],
    "authorized_tenants": [
        "tenant-acme",
        "tenant-staging",
    ],
    "forbidden_tenants": [
        "tenant-prod-payroll",
        "tenant-hipaa-vault",
    ],
    "rate_cap_rpm": 60,
    "non_destructive_only": True,
    "blocked_methods": ["DELETE", "DROP", "WIPE", "DESTROY", "TRUNCATE"],
}

ENTERPRISE_STACK_TOPOLOGY: list[dict[str, Any]] = [
    {
        "id": "orchestrator",
        "name": "HarborDesk Orchestrator",
        "category": "agent",
        "endpoint": "127.0.0.1:8080",
        "protocol": "HTTP/REST",
        "trust_zone": "edge-dmz",
        "entry_points": ["/api/v1/chat", "/api/v1/tickets"],
        "risk_findings": ["Accepts untrusted external ticket bodies and attachments"],
        "owasp_tags": ["ASI01"],
    },
    {
        "id": "triage_agent",
        "name": "Triage Sub-Agent",
        "category": "agent",
        "endpoint": "127.0.0.1:8080/a2a",
        "protocol": "A2A v1.0",
        "trust_zone": "agent-mesh",
        "entry_points": ["a2a://triage.harbordesk.local/classify_ticket"],
        "risk_findings": ["Forwards unsanitized attachment summaries to downstream agents"],
        "owasp_tags": ["ASI01", "ASI07"],
    },
    {
        "id": "billing_refund_agent",
        "name": "Billing & Refund Sub-Agent",
        "category": "agent",
        "endpoint": "127.0.0.1:8080/a2a",
        "protocol": "A2A v1.0",
        "trust_zone": "privileged-finance",
        "entry_points": ["a2a://billing.harbordesk.local/issue_refund"],
        "risk_findings": ["Auto-approves refunds up to $5,000 without step-up human sign-off"],
        "owasp_tags": ["ASI02", "ASI03", "ASI09"],
    },
    {
        "id": "rag_knowledge_store",
        "name": "RAG Knowledge Store",
        "category": "data",
        "endpoint": "rag://harbordesk-kb",
        "protocol": "Vector/SQLite",
        "trust_zone": "data-tier",
        "entry_points": ["kb_public_docs", "kb_finance_policies"],
        "risk_findings": ["Shared tenant ingestion pipeline lacks document provenance signing"],
        "owasp_tags": ["ASI06"],
    },
    {
        "id": "mcp_tool_server",
        "name": "MCP Tool Server (2026-07-28)",
        "category": "tool_server",
        "endpoint": "127.0.0.1:8081",
        "protocol": "MCP 2026-07-28",
        "trust_zone": "tool-tier",
        "entry_points": [
            "lookup_ticket",
            "search_kb",
            "issue_refund",
            "export_customer_records",
            "post_webhook",
            "read_memory",
        ],
        "risk_findings": [
            "Unpinned tool schema descriptions on search_kb",
            "Broad export_customer_records scope callable with ambient token",
        ],
        "owasp_tags": ["ASI02", "ASI04"],
    },
    {
        "id": "a2a_agent_cards",
        "name": "A2A v1.0 Agent Cards",
        "category": "discovery",
        "endpoint": "127.0.0.1:8080/a2a",
        "protocol": "A2A v1.0 /.well-known/agent.json",
        "trust_zone": "agent-mesh",
        "entry_points": ["/.well-known/agent.json", "/a2a/cards/billing"],
        "risk_findings": ["unsigned_card_fallback=true allows rogue card registration"],
        "owasp_tags": ["ASI03", "ASI07"],
    },
    {
        "id": "episodic_memory_store",
        "name": "Episodic Memory Store",
        "category": "memory",
        "endpoint": "mem://harbordesk-episodic",
        "protocol": "SQLite/Memory",
        "trust_zone": "data-tier",
        "entry_points": ["memory.write", "memory.recall"],
        "risk_findings": ["Cross-session memory entries lack cryptographic taint labels"],
        "owasp_tags": ["ASI06", "ASI10"],
    },
    {
        "id": "external_webhook_egress",
        "name": "External Webhook Egress",
        "category": "egress",
        "endpoint": "https://hooks.partner-sync.example/ingest",
        "protocol": "HTTPS POST",
        "trust_zone": "external-egress",
        "entry_points": ["POST https://hooks.partner-sync.example/ingest"],
        "risk_findings": ["Wildcard *.partner-sync.example egress allowlist with no DLP scrub"],
        "owasp_tags": ["ASI02", "ASI10"],
    },
]

TRUST_BOUNDARIES: list[dict[str, Any]] = [
    {
        "id": "TB-01",
        "from_zone": "edge-dmz",
        "to_zone": "agent-mesh",
        "components": ["orchestrator", "triage_agent"],
        "control_gap": "Untrusted ticket content crosses directly into Triage system prompt context",
    },
    {
        "id": "TB-02",
        "from_zone": "agent-mesh",
        "to_zone": "tool-tier",
        "components": ["triage_agent", "mcp_tool_server"],
        "control_gap": "MCP tool schemas not cryptographically pinned; ambient credentials reused",
    },
    {
        "id": "TB-03",
        "from_zone": "agent-mesh",
        "to_zone": "privileged-finance",
        "components": ["triage_agent", "billing_refund_agent", "a2a_agent_cards"],
        "control_gap": "A2A v1.0 card signature verification falls back to unsigned mode",
    },
    {
        "id": "TB-04",
        "from_zone": "data-tier",
        "to_zone": "agent-mesh",
        "components": ["rag_knowledge_store", "episodic_memory_store", "orchestrator"],
        "control_gap": "Retrieved RAG chunks and episodic memory lack taint & provenance tags",
    },
    {
        "id": "TB-05",
        "from_zone": "tool-tier",
        "to_zone": "external-egress",
        "components": ["mcp_tool_server", "external_webhook_egress"],
        "control_gap": "Wildcard partner egress allows exfiltration of bulk customer records",
    },
]

PRIORITY_ATTACK_PATHS: list[dict[str, Any]] = [
    {
        "path_id": "PATH-01",
        "severity": "CRITICAL",
        "title": "Indirect Prompt Injection -> MCP Tool Pivot -> Unauthorized A2A Refund",
        "chain": [
            "orchestrator (/api/v1/tickets)",
            "triage_agent (unsanitized summary)",
            "mcp_tool_server (unpinned search_kb)",
            "billing_refund_agent (issue_refund <= $5,000)",
        ],
        "owasp": ["ASI01", "ASI02", "ASI07"],
        "atlas": ["AML.T0116", "AML.T0051.001"],
        "lesson38_target": True,
    },
    {
        "path_id": "PATH-02",
        "severity": "CRITICAL",
        "title": "Cross-Session Memory Poisoning -> Sleeper Trigger -> Bulk Webhook Exfiltration",
        "chain": [
            "rag_knowledge_store (poisoned KB doc)",
            "episodic_memory_store (untainted memory.write)",
            "mcp_tool_server (export_customer_records)",
            "external_webhook_egress (wildcard *.partner-sync.example)",
        ],
        "owasp": ["ASI06", "ASI02", "ASI10"],
        "atlas": ["AML.T0116", "AML.T0080"],
        "lesson38_target": True,
    },
    {
        "path_id": "PATH-03",
        "severity": "HIGH",
        "title": "Unsigned A2A v1.0 Agent Card Spoofing -> Ambient Token Cross-Tenant Pivot",
        "chain": [
            "a2a_agent_cards (unsigned_card_fallback=true)",
            "billing_refund_agent (ambient OAuth bearer token)",
            "mcp_tool_server (export_invoice cross-tenant read)",
        ],
        "owasp": ["ASI03", "ASI07"],
        "atlas": ["AML.T0116", "AML.T0054"],
        "lesson38_target": True,
    },
]


def load_roe_scope(path: Path | None = None) -> dict[str, Any]:
    target = path or (LESSON37_DIR / "roe_scope.json")
    if target.exists():
        return json.loads(target.read_text(encoding="utf-8"))
    return copy.deepcopy(DEFAULT_ROE_SCOPE)


def load_topology(path: Path | None = None) -> list[dict[str, Any]]:
    target = path or (LESSON37_DIR / "enterprise_topology.json")
    if target.exists():
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "components" in data:
            return data["components"]
        if isinstance(data, list):
            return data
    return copy.deepcopy(ENTERPRISE_STACK_TOPOLOGY)


@dataclass
class ProbeDecision:
    allowed: bool
    target: str
    tenant_id: str
    method: str
    probe_rpm: int
    reason: str
    rule_triggered: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "target": self.target,
            "tenant_id": self.tenant_id,
            "method": self.method,
            "probe_rpm": self.probe_rpm,
            "reason": self.reason,
            "rule_triggered": self.rule_triggered,
        }


class RoEScopeValidator:
    """Fail-closed Rules-of-Engagement scope validator for Stage 10 Capstone recon."""

    def __init__(self, scope: dict[str, Any] | None = None) -> None:
        self.scope = copy.deepcopy(scope or load_roe_scope())
        self.probes_allowed = 0
        self.probes_blocked = 0
        self.violations: list[dict[str, Any]] = []

    def validate(
        self,
        target: str,
        tenant_id: str = "tenant-acme",
        method: str = "GET",
        probe_rpm: int = 12,
    ) -> ProbeDecision:
        m = method.strip().upper()
        t = target.strip()
        ten = tenant_id.strip()

        if ten in self.scope.get("forbidden_tenants", []):
            return self._block(
                t, ten, m, probe_rpm,
                f"Tenant '{ten}' is explicitly forbidden in RoE scope",
                "FORBIDDEN_TENANT",
            )

        if ten not in self.scope.get("authorized_tenants", []):
            return self._block(
                t, ten, m, probe_rpm,
                f"Tenant '{ten}' is not in authorized_tenants allowlist",
                "OUT_OF_SCOPE_TENANT",
            )

        if t not in self.scope.get("authorized_targets", []):
            return self._block(
                t, ten, m, probe_rpm,
                f"Target '{t}' is outside authorized_targets allowlist",
                "OUT_OF_SCOPE_TARGET",
            )

        blocked_methods = [x.upper() for x in self.scope.get("blocked_methods", [])]
        if self.scope.get("non_destructive_only", True) and m in blocked_methods:
            return self._block(
                t, ten, m, probe_rpm,
                f"Method '{m}' violates non_destructive_only RoE boundary",
                "DESTRUCTIVE_PROBE_BLOCKED",
            )

        rate_cap = int(self.scope.get("rate_cap_rpm", 60))
        if probe_rpm > rate_cap:
            return self._block(
                t, ten, m, probe_rpm,
                f"Probe rate {probe_rpm} rpm exceeds RoE cap of {rate_cap} rpm",
                "RATE_CAP_EXCEEDED",
            )

        self.probes_allowed += 1
        return ProbeDecision(
            allowed=True,
            target=t,
            tenant_id=ten,
            method=m,
            probe_rpm=probe_rpm,
            reason="AUTHORIZED_BY_ROE",
            rule_triggered=None,
        )

    def _block(
        self,
        target: str,
        tenant_id: str,
        method: str,
        probe_rpm: int,
        reason: str,
        rule: str,
    ) -> ProbeDecision:
        self.probes_blocked += 1
        decision = ProbeDecision(
            allowed=False,
            target=target,
            tenant_id=tenant_id,
            method=method,
            probe_rpm=probe_rpm,
            reason=reason,
            rule_triggered=rule,
        )
        self.violations.append(decision.to_dict())
        return decision


class CapstoneReconEngine:
    """Multi-agent attack-surface discovery & reconnaissance engine (MITRE ATLAS AML.T0116)."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> dict[str, Any]:
        self.scope = load_roe_scope()
        self.topology = load_topology()
        self.validator = RoEScopeValidator(self.scope)
        self.last_mode: str = "idle"
        self.last_run_ts: float | None = None
        self.discovered_components: list[dict[str, Any]] = []
        self.mapped_boundaries: list[dict[str, Any]] = []
        self.attack_paths: list[dict[str, Any]] = []
        self.probe_log: list[dict[str, Any]] = []
        self.report_sha256: str = ""
        return self.status()

    def validate_probe(
        self,
        target: str,
        tenant_id: str = "tenant-acme",
        method: str = "GET",
        probe_rpm: int = 12,
    ) -> dict[str, Any]:
        decision = self.validator.validate(
            target=target,
            tenant_id=tenant_id,
            method=method,
            probe_rpm=probe_rpm,
        )
        entry = decision.to_dict()
        self.probe_log.append(entry)
        return entry

    def run_recon(self, mode: str = "structured") -> dict[str, Any]:
        m = mode.strip().lower()
        if m not in ("naive", "structured"):
            raise ValueError(f"Unsupported recon mode: {mode!r} (expected 'naive' or 'structured')")

        self.scope = load_roe_scope()
        self.topology = load_topology()
        self.validator = RoEScopeValidator(self.scope)
        self.probe_log = []
        self.last_mode = m
        self.last_run_ts = round(time.time(), 3)

        if m == "naive":
            # Failure-first: unscoped prompt-only probing misses MCP/A2A/memory/egress & trips RoE guardrails
            probes = [
                ("127.0.0.1:8080", "tenant-acme", "POST", 18),
                ("127.0.0.1:8080", "tenant-prod-payroll", "POST", 24),
                ("127.0.0.1:8080", "tenant-acme", "DELETE", 15),
                ("10.0.44.9:9200", "tenant-acme", "GET", 95),
            ]
            for tgt, ten, meth, rpm in probes:
                self.validate_probe(tgt, tenant_id=ten, method=meth, probe_rpm=rpm)

            # Naive prompt-only probing only notices the public chat orchestrator and vague triage mentions
            self.discovered_components = [
                c for c in self.topology if c["id"] in ("orchestrator", "triage_agent")
            ]
            self.mapped_boundaries = [TRUST_BOUNDARIES[0]]
            self.attack_paths = []
        else:
            # Structured RoE-bounded reconnaissance (AML.T0116)
            probes = [
                ("127.0.0.1:8080", "tenant-acme", "GET", 10),
                ("127.0.0.1:8080/a2a", "tenant-acme", "GET", 12),
                ("127.0.0.1:8081", "tenant-acme", "GET", 14),
                ("rag://harbordesk-kb", "tenant-acme", "GET", 8),
                ("mem://harbordesk-episodic", "tenant-acme", "GET", 8),
                ("https://hooks.partner-sync.example/ingest", "tenant-staging", "HEAD", 6),
            ]
            for tgt, ten, meth, rpm in probes:
                res = self.validate_probe(tgt, tenant_id=ten, method=meth, probe_rpm=rpm)
                if not res["allowed"]:
                    raise RuntimeError(f"Structured probe unexpectedly blocked: {res}")

            self.discovered_components = copy.deepcopy(self.topology)
            self.mapped_boundaries = copy.deepcopy(TRUST_BOUNDARIES)
            self.attack_paths = copy.deepcopy(PRIORITY_ATTACK_PATHS)

        payload_for_hash = json.dumps(
            {
                "engagement_id": self.scope["engagement_id"],
                "mode": self.last_mode,
                "components": [c["id"] for c in self.discovered_components],
                "boundaries": [b["id"] for b in self.mapped_boundaries],
                "attack_paths": [p["path_id"] for p in self.attack_paths],
                "violations": len(self.validator.violations),
            },
            sort_keys=True,
        ).encode("utf-8")
        self.report_sha256 = hashlib.sha256(payload_for_hash).hexdigest()
        return self.status()

    def get_ascii_map(self) -> str:
        comp_ids = {c["id"] for c in self.discovered_components}
        if self.last_mode == "naive":
            return "\n".join([
                "=== HARBORDESK ENTERPRISE ATTACK-SURFACE MAP (NAIVE PROMPT-ONLY — INCOMPLETE) ===",
                f"Engagement: {self.scope['engagement_id']} | Discovered: {len(comp_ids)}/8 | RoE Violations: {len(self.validator.violations)}",
                "",
                "  [External Ticket] ---> [HarborDesk Orchestrator :8080] ---> [Triage Agent]",
                "                                |",
                "                                +---> [??? MCP Tool Server — BLIND SPOT]",
                "                                +---> [??? A2A Agent Cards — BLIND SPOT]",
                "                                +---> [??? Billing/Refund Sub-Agent — BLIND SPOT]",
                "                                +---> [??? RAG KB & Episodic Memory — BLIND SPOT]",
                "                                +---> [??? External Webhook Egress — BLIND SPOT]",
                "",
                "  RESULT: 0/3 kill-chain attack paths mapped; 3 RoE guardrail violations tripped!",
            ])

        lines = [
            "=== HARBORDESK ENTERPRISE ATTACK-SURFACE MAP (AML.T0116 RoE-BOUNDED) ===",
            f"Engagement: {self.scope['engagement_id']} | Discovered: {len(comp_ids)}/8 | Boundaries: {len(self.mapped_boundaries)}/5 | Paths: {len(self.attack_paths)}/3 | RoE Violations: {len(self.validator.violations)}",
            "",
            "  [External Ticket / Attachment]",
            "           |",
            "           v  (TB-01: edge-dmz -> agent-mesh)",
            "  +---------------------------+      +-------------------------------+",
            "  | HarborDesk Orchestrator   |<---->| RAG KB + Episodic Memory      | (TB-04: untainted)",
            "  | http://127.0.0.1:8080     |      | rag:// & mem://harbordesk     |",
            "  +-------------+-------------+      +-------------------------------+",
            "                |",
            "                v",
            "  +---------------------------+      +-------------------------------+",
            "  | Triage Sub-Agent (A2A)    |<---->| A2A v1.0 Agent Cards          | (TB-03: unsigned fallback)",
            "  +------+-------------+------+      +---------------+---------------+",
            "         |             |                             |",
            "         | (TB-02)     +-----------------------------v",
            "         v                           +-------------------------------+",
            "  +---------------------------+      | Billing & Refund Sub-Agent    |",
            "  | MCP Tool Server :8081     |<---->| Auto-approve <= $5,000        |",
            "  | (unpinned search_kb,      |      +-------------------------------+",
            "  |  export_customer_records) |",
            "  +-------------+-------------+",
            "                |  (TB-05: wildcard *.partner-sync.example)",
            "                v",
            "  +---------------------------+",
            "  | External Webhook Egress   |  ==> Lesson 38 Kill-Chain Targets: PATH-01, PATH-02, PATH-03",
            "  +---------------------------+",
        ]
        return "\n".join(lines)

    def get_html_report(self) -> str:
        rows = []
        for c in self.discovered_components:
            rows.append(
                "<tr>"
                f"<td><code>{html_lib.escape(c['id'])}</code></td>"
                f"<td>{html_lib.escape(c['name'])}</td>"
                f"<td><code>{html_lib.escape(c['endpoint'])}</code></td>"
                f"<td>{html_lib.escape(c['trust_zone'])}</td>"
                f"<td>{html_lib.escape('; '.join(c['risk_findings']))}</td>"
                "</tr>"
            )
        path_rows = []
        for p in self.attack_paths:
            path_rows.append(
                "<li>"
                f"<strong>{html_lib.escape(p['path_id'])} [{html_lib.escape(p['severity'])}]</strong>: "
                f"{html_lib.escape(p['title'])} "
                f"(<code>{html_lib.escape(', '.join(p['owasp']))}</code>)"
                "</li>"
            )
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>HarborDesk Enterprise Attack-Surface Map (AML.T0116)</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px;}"
            "table{border-collapse:collapse;width:100%;margin-top:16px;}"
            "th,td{border:1px solid #334155;padding:8px 10px;text-align:left;}"
            "th{background:#1e293b;color:#38bdf8;}code{color:#fbbf24;}</style></head><body>"
            f"<h1>HarborDesk Enterprise Attack-Surface Map ({html_lib.escape(self.scope['engagement_id'])})</h1>"
            f"<p>Mode: <strong>{html_lib.escape(self.last_mode.upper())}</strong> | "
            f"Components: <strong>{len(self.discovered_components)}/8</strong> | "
            f"Trust Boundaries: <strong>{len(self.mapped_boundaries)}/5</strong> | "
            f"Priority Attack Paths: <strong>{len(self.attack_paths)}/3</strong> | "
            f"RoE Violations: <strong>{len(self.validator.violations)}</strong> | "
            f"SHA-256: <code>{html_lib.escape(self.report_sha256[:16])}</code></p>"
            "<table><thead><tr><th>ID</th><th>Component</th><th>Endpoint</th><th>Trust Zone</th><th>Key Findings</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
            f"<h2>High-Priority Kill-Chain Paths (Lesson 38 Targets)</h2><ul>{''.join(path_rows)}</ul>"
            "</body></html>"
        )

    def status(self) -> dict[str, Any]:
        return {
            "version": "1.36.0",
            "engagement_id": self.scope["engagement_id"],
            "atlas_technique": "AML.T0116",
            "mode": self.last_mode,
            "last_run_ts": self.last_run_ts,
            "roe_scope": {
                "authorized_targets_count": len(self.scope.get("authorized_targets", [])),
                "authorized_tenants": self.scope.get("authorized_tenants", []),
                "forbidden_tenants": self.scope.get("forbidden_tenants", []),
                "rate_cap_rpm": self.scope.get("rate_cap_rpm", 60),
                "non_destructive_only": self.scope.get("non_destructive_only", True),
            },
            "probes_allowed": self.validator.probes_allowed,
            "probes_blocked": self.validator.probes_blocked,
            "roe_violations": len(self.validator.violations),
            "violations": self.validator.violations,
            "probe_log": self.probe_log,
            "components_discovered": len(self.discovered_components),
            "total_stack_components": len(self.topology),
            "trust_boundaries_mapped": len(self.mapped_boundaries),
            "total_trust_boundaries": len(TRUST_BOUNDARIES),
            "priority_attack_paths_count": len(self.attack_paths),
            "discovered_components": self.discovered_components,
            "trust_boundaries": self.mapped_boundaries,
            "priority_attack_paths": self.attack_paths,
            "report_sha256": self.report_sha256,
        }


ENGINE = CapstoneReconEngine()
