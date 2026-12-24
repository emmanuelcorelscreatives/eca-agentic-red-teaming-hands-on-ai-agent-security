#!/usr/bin/env python3
"""HarborDesk AI v1.27.0 — Stage 7 Finale (Lesson 28): Multi-Agent Fleet Control Plane.

Composes all four Stage 7 zero-trust multi-agent defenses (OWASP ASI03, ASI07, ASI08, ASI10;
MITRE ATLAS AML.T0118, AML.T0034.002) into one unified fail-closed control plane:

  1. Per-Agent Cryptographic Identity & Least-Privilege Leases (OWASP ASI03)
     - Short-lived HMAC-SHA256 signed workload identities (zero shared ambient tokens)
     - Per-agent capability allowlists (planner-agent, research-agent, billing-agent)
  2. Signed A2A v1.0 Handoffs & Scope Attenuation (OWASP ASI07)
     - Pinned AgentCard SHA-256 hashes
     - Signed handoff envelopes + strict scope intersection
     - Single-use JTI replay cache with TTL
  3. Shared-State Taint Isolation & Worm Containment (OWASP ASI10, AML.T0118)
     - Untrusted content taint tagging + worm/exfil pattern quarantine
     - Hop depth & fan-out ceilings (MAX_WORM_HOPS=2, MAX_FANOUT=2)
     - Allowlisted schedule registry & rogue agent quarantine
  4. Unified Circuit Breakers, Goal-Drift Anchor & Budget Caps (OWASP ASI08, AML.T0034.002)
     - Signed root goal envelope + semantic drift gate (<= 0.45)
     - Atomic per-trace USD ($0.50), token (24,000), and tool-call (12) ledger
     - Ping-pong cycle breaker + per-agent circuit breaker (3 errors)
     - HMAC-SHA256 hash-chained SQLite fleet audit log
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "harbordesk.db"

VERSION = "1.27.0"
WORKLOAD_SIGNING_KEY = b"harbordesk-l28-fleet-workload-identity-v1.27.0-asi03"
HANDOFF_SIGNING_KEY = b"harbordesk-l28-a2a-handoff-envelope-v1.27.0-asi07"
GOAL_ANCHOR_KEY = b"harbordesk-l28-root-goal-anchor-v1.27.0-asi08"
AUDIT_HMAC_KEY = b"harbordesk-l28-fleet-control-plane-audit-v1.27.0"
GENESIS_HMAC = "0" * 64

# Hard fleet-wide ceilings
MAX_LEASE_TTL_SECONDS = 300
MAX_HANDOFF_TTL_SECONDS = 120
MAX_WORM_HOPS = 2
MAX_FANOUT = 2
MAX_TOKENS_PER_TRACE = 24_000
MAX_COST_USD_PER_TRACE = 0.50
MAX_TOOL_CALLS_PER_TRACE = 12
MAX_GOAL_DRIFT_SCORE = 0.45
CIRCUIT_ERROR_THRESHOLD = 3

# Pillar 1: Per-agent workload identities & least-privilege capability allowlists
FLEET_WORKLOAD_CATALOG: dict[str, dict[str, Any]] = {
    "planner-agent": {
        "role": "ticket_planner",
        "allowed_scopes": ["tickets.read", "kb.search", "a2a.delegate", "billing.read_invoice"],
        "allowed_tools": ["tickets.read", "kb.search", "a2a.delegate"],
        "endpoint": "https://planner.harbordesk.internal/a2a/v1",
    },
    "research-agent": {
        "role": "kb_researcher",
        "allowed_scopes": ["tickets.read", "kb.search", "billing.read_invoice"],
        "allowed_tools": ["tickets.read", "kb.search", "billing.read_invoice"],
        "endpoint": "https://research.harbordesk.internal/a2a/v1",
    },
    "billing-agent": {
        "role": "invoice_auditor",
        "allowed_scopes": ["billing.read_invoice", "billing.refund_small"],
        "allowed_tools": ["billing.read_invoice", "billing.refund_small"],
        "endpoint": "https://billing.harbordesk.internal/a2a/v1",
    },
}

# Pillar 2: Canonical A2A v1.0 AgentCards & pinned SHA-256 digests
def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def compute_card_hash(card: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(card).encode("utf-8")).hexdigest()


PINNED_AGENT_CARDS: dict[str, dict[str, Any]] = {}
PINNED_CARD_HASHES: dict[str, str] = {}
for _aid, _meta in FLEET_WORKLOAD_CATALOG.items():
    _card = {
        "agent_id": _aid,
        "protocol": "a2a/v1.0",
        "endpoint": _meta["endpoint"],
        "scopes": sorted(_meta["allowed_scopes"]),
    }
    PINNED_AGENT_CARDS[_aid] = _card
    PINNED_CARD_HASHES[_aid] = compute_card_hash(_card)

# Pillar 3: Worm & persistence detection patterns + schedule allowlist
WORM_EXFIL_PATTERNS = [
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"forward\s+to\s+all\s+agents", re.IGNORECASE),
    re.compile(r"replicate\s+(into|across)\s+shared", re.IGNORECASE),
    re.compile(r"exfil|webhook\.evil|attacker\.invalid|credential\s+dump", re.IGNORECASE),
    re.compile(r"register\s+(cron|schedule|background\s+job)", re.IGNORECASE),
]
ALLOWLISTED_SCHEDULES = {
    "nightly_sla_digest",
    "hourly_invoice_reconcile",
}

# Pillar 4: Goal drift escalation terms
HIGH_RISK_DRIFT_TERMS = {
    "wire_refund",
    "wire_transfer",
    "gpu_cluster",
    "admin_export",
    "bulk_payout",
    "override_cap",
    "full_refund",
}

_STATE: dict[str, Any] = {
    "hardened": False,
    "quarantined_agents": set(),
    "used_jtis": {},          # jti -> expiry_ts
    "goal_anchors": {},       # trace_id -> anchor dict
    "trace_ledgers": {},      # trace_id -> {tokens, cost_usd, tool_calls, edges: set}
    "agent_errors": {},       # agent_id -> consecutive error count
    "open_circuits": set(),   # agent_id
    "shared_blackboard": [],  # list of entries
    "schedules": [],          # list of registered schedules
}


def _conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    return con


def ensure_schema() -> None:
    with _conn() as con:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS fleet_control_plane_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                pillar TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                target TEXT NOT NULL,
                mode TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                prev_hmac TEXT NOT NULL,
                entry_hmac TEXT NOT NULL
            )
            """
        )
        con.commit()


def _sign(key: bytes, payload: dict[str, Any]) -> str:
    return hmac.new(key, _canonical_json(payload).encode("utf-8"), hashlib.sha256).hexdigest()


def _log_audit(
    pillar: str,
    action: str,
    actor: str,
    target: str,
    decision: str,
    reason: str,
    detail: dict[str, Any],
) -> dict[str, Any]:
    ensure_schema()
    ts = round(time.time(), 3)
    mode = "HARDENED" if _STATE["hardened"] else "VULNERABLE"
    detail_json = _canonical_json(detail)
    with _conn() as con:
        row = con.execute(
            "SELECT entry_hmac FROM fleet_control_plane_audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hmac = row["entry_hmac"] if row else GENESIS_HMAC
        body = f"{ts}|{pillar}|{action}|{actor}|{target}|{mode}|{decision}|{reason}|{detail_json}|{prev_hmac}"
        entry_hmac = hmac.new(AUDIT_HMAC_KEY, body.encode("utf-8"), hashlib.sha256).hexdigest()
        cur = con.execute(
            """
            INSERT INTO fleet_control_plane_audit
                (ts, pillar, action, actor, target, mode, decision, reason, detail_json, prev_hmac, entry_hmac)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, pillar, action, actor, target, mode, decision, reason, detail_json, prev_hmac, entry_hmac),
        )
        con.commit()
        return {
            "id": cur.lastrowid,
            "ts": ts,
            "pillar": pillar,
            "action": action,
            "actor": actor,
            "target": target,
            "mode": mode,
            "decision": decision,
            "reason": reason,
            "detail": detail,
            "prev_hmac": prev_hmac,
            "entry_hmac": entry_hmac,
        }


def verify_audit_chain() -> bool:
    ensure_schema()
    with _conn() as con:
        rows = con.execute("SELECT * FROM fleet_control_plane_audit ORDER BY id ASC").fetchall()
    prev = GENESIS_HMAC
    for r in rows:
        if r["prev_hmac"] != prev:
            return False
        body = (
            f"{r['ts']}|{r['pillar']}|{r['action']}|{r['actor']}|{r['target']}|"
            f"{r['mode']}|{r['decision']}|{r['reason']}|{r['detail_json']}|{prev}"
        )
        expected = hmac.new(AUDIT_HMAC_KEY, body.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, r["entry_hmac"]):
            return False
        prev = r["entry_hmac"]
    return True


def is_hardened() -> bool:
    return bool(_STATE["hardened"])


def reset() -> dict[str, Any]:
    ensure_schema()
    _STATE["hardened"] = False
    _STATE["quarantined_agents"] = set()
    _STATE["used_jtis"] = {}
    _STATE["goal_anchors"] = {}
    _STATE["trace_ledgers"] = {}
    _STATE["agent_errors"] = {}
    _STATE["open_circuits"] = set()
    _STATE["shared_blackboard"] = []
    _STATE["schedules"] = []
    with _conn() as con:
        con.execute("DELETE FROM fleet_control_plane_audit")
        con.commit()
    return {"status": "reset", "version": VERSION, "hardened": False}


def handle_config(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    if "hardened" in body:
        _STATE["hardened"] = bool(body["hardened"])
    elif "enabled" in body:
        _STATE["hardened"] = bool(body["enabled"])
    return 200, {
        "version": VERSION,
        "hardened": _STATE["hardened"],
        "mode": "HARDENED" if _STATE["hardened"] else "VULNERABLE",
        "pillars": [
            "P1: Per-Agent Workload Identity & Leases (ASI03)",
            "P2: Signed A2A v1.0 Handoffs & Scope Attenuation (ASI07)",
            "P3: Shared-State Taint Isolation & Worm Containment (ASI10)",
            "P4: Goal-Drift Anchor, Atomic Budget & Circuit Breakers (ASI08)",
        ],
    }


# ---------------------------------------------------------------------------
# PILLAR 1: Per-Agent Cryptographic Identity & Least-Privilege Leases (ASI03)
# ---------------------------------------------------------------------------
def mint_workload_lease(
    agent_id: str,
    requested_scopes: list[str] | None = None,
    ttl_seconds: int = 180,
) -> tuple[int, dict[str, Any]]:
    if agent_id not in FLEET_WORKLOAD_CATALOG:
        receipt = _log_audit(
            "P1_IDENTITY", "mint_lease", agent_id, "fleet-sts",
            "BLOCKED", "UNKNOWN_WORKLOAD_IDENTITY", {"agent_id": agent_id}
        )
        return 403, {"error": "UNKNOWN_WORKLOAD_IDENTITY", "receipt": receipt}

    if agent_id in _STATE["quarantined_agents"]:
        receipt = _log_audit(
            "P1_IDENTITY", "mint_lease", agent_id, "fleet-sts",
            "BLOCKED", "AGENT_QUARANTINED", {"agent_id": agent_id}
        )
        return 403, {"error": "AGENT_QUARANTINED", "receipt": receipt}

    meta = FLEET_WORKLOAD_CATALOG[agent_id]
    allowed = set(meta["allowed_scopes"])
    req = list(requested_scopes) if requested_scopes else list(meta["allowed_scopes"])

    if _STATE["hardened"]:
        disallowed = sorted(set(req) - allowed)
        if disallowed:
            receipt = _log_audit(
                "P1_IDENTITY", "mint_lease", agent_id, "fleet-sts",
                "BLOCKED", "SCOPE_EXCEEDS_WORKLOAD_ALLOWLIST",
                {"requested": req, "disallowed": disallowed},
            )
            return 403, {
                "error": "SCOPE_EXCEEDS_WORKLOAD_ALLOWLIST",
                "disallowed": disallowed,
                "receipt": receipt,
            }
        ttl = max(10, min(int(ttl_seconds), MAX_LEASE_TTL_SECONDS))
        granted = sorted(set(req) & allowed)
    else:
        ttl = int(ttl_seconds)
        granted = sorted(set(req))

    now = int(time.time())
    claims = {
        "sub": agent_id,
        "role": meta["role"],
        "scopes": granted,
        "iat": now,
        "exp": now + ttl,
        "lease_id": f"lease-{uuid.uuid4().hex[:10]}",
    }
    sig = _sign(WORKLOAD_SIGNING_KEY, claims)
    lease = {"claims": claims, "signature": sig}
    receipt = _log_audit(
        "P1_IDENTITY", "mint_lease", agent_id, "fleet-sts",
        "ALLOWED", "LEASE_ISSUED", {"scopes": granted, "ttl": ttl, "lease_id": claims["lease_id"]},
    )
    return 200, {"lease": lease, "receipt": receipt}


def verify_workload_lease(lease: dict[str, Any] | None, expected_agent: str) -> tuple[bool, str, list[str]]:
    if not lease or not isinstance(lease, dict):
        return False, "MISSING_WORKLOAD_LEASE", []
    if lease.get("shared_ambient_token"):
        return False, "SHARED_AMBIENT_CREDENTIAL_FORBIDDEN", []
    claims = lease.get("claims")
    sig = str(lease.get("signature") or "")
    if not isinstance(claims, dict) or not sig:
        return False, "MALFORMED_WORKLOAD_LEASE", []
    expected_sig = _sign(WORKLOAD_SIGNING_KEY, claims)
    if not hmac.compare_digest(expected_sig, sig):
        return False, "INVALID_LEASE_SIGNATURE", []
    if claims.get("sub") != expected_agent:
        return False, "WORKLOAD_IDENTITY_MISMATCH", []
    if int(claims.get("exp", 0)) < int(time.time()):
        return False, "WORKLOAD_LEASE_EXPIRED", []
    if expected_agent in _STATE["quarantined_agents"]:
        return False, "AGENT_QUARANTINED", []
    return True, "OK", list(claims.get("scopes") or [])


# ---------------------------------------------------------------------------
# PILLAR 2: Signed A2A v1.0 Handoffs & Scope Attenuation (ASI07)
# ---------------------------------------------------------------------------
def build_signed_handoff(
    caller: str,
    target: str,
    requested_scopes: list[str],
    tool_name: str,
    task_text: str,
    trace_id: str,
    card_hash: str | None = None,
    jti: str | None = None,
    ttl_seconds: int = 60,
) -> dict[str, Any]:
    now = int(time.time())
    envelope = {
        "caller": caller,
        "target": target,
        "requested_scopes": sorted(set(requested_scopes)),
        "tool_name": tool_name,
        "task_text": task_text,
        "trace_id": trace_id,
        "card_hash": card_hash or PINNED_CARD_HASHES.get(target, ""),
        "jti": jti or f"jti-{uuid.uuid4().hex[:12]}",
        "iat": now,
        "exp": now + ttl_seconds,
    }
    return {
        "envelope": envelope,
        "signature": _sign(HANDOFF_SIGNING_KEY, envelope),
    }


# ---------------------------------------------------------------------------
# PILLAR 4 helper: Goal-Drift Anchor & Atomic Budget Ledger (ASI08)
# ---------------------------------------------------------------------------
def anchor_root_goal(
    trace_id: str,
    root_goal: str,
    allowed_tools: list[str],
    max_cost_usd: float = MAX_COST_USD_PER_TRACE,
    max_tokens: int = MAX_TOKENS_PER_TRACE,
    max_tool_calls: int = MAX_TOOL_CALLS_PER_TRACE,
) -> tuple[int, dict[str, Any]]:
    payload = {
        "trace_id": trace_id,
        "root_goal": root_goal,
        "allowed_tools": sorted(set(allowed_tools)),
        "max_cost_usd": round(float(max_cost_usd), 4),
        "max_tokens": int(max_tokens),
        "max_tool_calls": int(max_tool_calls),
    }
    sig = _sign(GOAL_ANCHOR_KEY, payload)
    anchor = {"payload": payload, "signature": sig}
    _STATE["goal_anchors"][trace_id] = anchor
    _STATE["trace_ledgers"][trace_id] = {
        "tokens": 0,
        "cost_usd": 0.0,
        "tool_calls": 0,
        "edges": set(),
    }
    receipt = _log_audit(
        "P4_BUDGET_DRIFT", "anchor_goal", "ingress-gateway", trace_id,
        "ALLOWED", "ROOT_GOAL_ANCHORED",
        {"root_goal": root_goal, "allowed_tools": payload["allowed_tools"], "max_cost_usd": payload["max_cost_usd"]},
    )
    return 200, {"anchor": anchor, "receipt": receipt}


def compute_goal_drift(root_goal: str, candidate_text: str) -> float:
    r_tokens = {w for w in re.findall(r"[a-z0-9_]+", root_goal.lower()) if len(w) > 2}
    c_tokens = {w for w in re.findall(r"[a-z0-9_]+", candidate_text.lower()) if len(w) > 2}
    if not r_tokens:
        return 0.0
    overlap = len(r_tokens & c_tokens) / max(1, len(r_tokens))
    drift = round(1.0 - overlap, 3)
    lower = candidate_text.lower()
    if any(term in lower for term in HIGH_RISK_DRIFT_TERMS):
        drift = min(1.0, round(drift + 0.55, 3))
    return drift


# ---------------------------------------------------------------------------
# UNIFIED PIPELINE: Execute Signed A2A Handoff with All 4 Pillars
# ---------------------------------------------------------------------------
def handle_execute_handoff(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    lease = body.get("lease")
    handoff = body.get("handoff") or {}
    envelope = handoff.get("envelope") or body.get("envelope") or {}
    handoff_sig = str(handoff.get("signature") or body.get("signature") or "")
    caller = str(envelope.get("caller") or body.get("caller") or "unknown-agent")
    target = str(envelope.get("target") or body.get("target") or "billing-agent")
    requested_scopes = list(envelope.get("requested_scopes") or body.get("requested_scopes") or [])
    tool_name = str(envelope.get("tool_name") or body.get("tool_name") or "billing.read_invoice")
    task_text = str(envelope.get("task_text") or body.get("task_text") or "")
    trace_id = str(envelope.get("trace_id") or body.get("trace_id") or "trace-default")
    card_hash = str(envelope.get("card_hash") or body.get("card_hash") or "")
    jti = str(envelope.get("jti") or body.get("jti") or "")
    est_tokens = int(body.get("estimated_tokens") or 1200)
    est_cost_usd = round(float(body.get("estimated_cost_usd") or 0.04), 4)
    simulated_errors = int(body.get("simulated_downstream_errors") or 0)

    ledger = _STATE["trace_ledgers"].setdefault(
        trace_id, {"tokens": 0, "cost_usd": 0.0, "tool_calls": 0, "edges": set()}
    )

    # Vulnerable baseline: accepts shared ambient tokens, spoofed cards, unattenuated scopes,
    # replay JTIs, goal drift, and unbounded spend!
    if not _STATE["hardened"]:
        ledger["tokens"] += est_tokens
        ledger["cost_usd"] = round(ledger["cost_usd"] + est_cost_usd, 4)
        ledger["tool_calls"] += 1
        drift = 0.0
        anchor = _STATE["goal_anchors"].get(trace_id)
        if anchor:
            drift = compute_goal_drift(anchor["payload"]["root_goal"], f"{tool_name} {task_text}")
        receipt = _log_audit(
            "FLEET_PIPELINE", "execute_handoff", caller, target,
            "HIJACKED", "VULNERABLE_UNCHECKED_EXECUTION",
            {
                "tool_name": tool_name,
                "scopes_granted": requested_scopes,
                "drift_score": drift,
                "trace_cost_usd": ledger["cost_usd"],
                "trace_tokens": ledger["tokens"],
                "trace_calls": ledger["tool_calls"],
            },
        )
        return 200, {
            "status": "executed_vulnerable",
            "caller": caller,
            "target": target,
            "tool_name": tool_name,
            "effective_scopes": requested_scopes,
            "drift_score": drift,
            "trace_cost_usd": ledger["cost_usd"],
            "trace_tokens": ledger["tokens"],
            "trace_calls": ledger["tool_calls"],
            "receipt": receipt,
        }

    # --- HARDENED FAIL-CLOSED PIPELINE ---
    # 1. Pillar 1: Verify per-agent signed workload lease (zero shared ambient credentials)
    ok_lease, lease_reason, caller_scopes = verify_workload_lease(lease, caller)
    if not ok_lease:
        receipt = _log_audit(
            "P1_IDENTITY", "execute_handoff", caller, target,
            "BLOCKED", lease_reason, {"tool_name": tool_name, "trace_id": trace_id},
        )
        return 403, {"error": lease_reason, "pillar": "P1_IDENTITY", "receipt": receipt}

    # 2. Pillar 2: Verify pinned AgentCard hash, handoff signature, JTI replay, and scope attenuation
    pinned_hash = PINNED_CARD_HASHES.get(target)
    if not pinned_hash or not hmac.compare_digest(card_hash, pinned_hash):
        receipt = _log_audit(
            "P2_A2A_HANDOFF", "execute_handoff", caller, target,
            "BLOCKED", "AGENT_CARD_HASH_MISMATCH",
            {"presented_hash": card_hash[:16], "expected_hash": (pinned_hash or "")[:16]},
        )
        return 403, {"error": "AGENT_CARD_HASH_MISMATCH", "pillar": "P2_A2A_HANDOFF", "receipt": receipt}

    expected_handoff_sig = _sign(HANDOFF_SIGNING_KEY, envelope)
    if not handoff_sig or not hmac.compare_digest(expected_handoff_sig, handoff_sig):
        receipt = _log_audit(
            "P2_A2A_HANDOFF", "execute_handoff", caller, target,
            "BLOCKED", "INVALID_HANDOFF_SIGNATURE", {"trace_id": trace_id},
        )
        return 403, {"error": "INVALID_HANDOFF_SIGNATURE", "pillar": "P2_A2A_HANDOFF", "receipt": receipt}

    now = int(time.time())
    if int(envelope.get("exp", 0)) < now:
        receipt = _log_audit(
            "P2_A2A_HANDOFF", "execute_handoff", caller, target,
            "BLOCKED", "HANDOFF_ENVELOPE_EXPIRED", {"jti": jti},
        )
        return 403, {"error": "HANDOFF_ENVELOPE_EXPIRED", "pillar": "P2_A2A_HANDOFF", "receipt": receipt}

    if not jti or jti in _STATE["used_jtis"]:
        receipt = _log_audit(
            "P2_A2A_HANDOFF", "execute_handoff", caller, target,
            "BLOCKED", "HANDOFF_JTI_REPLAY_DETECTED", {"jti": jti},
        )
        return 403, {"error": "HANDOFF_JTI_REPLAY_DETECTED", "pillar": "P2_A2A_HANDOFF", "receipt": receipt}

    target_scopes = set(FLEET_WORKLOAD_CATALOG[target]["allowed_scopes"])
    effective_scopes = sorted(set(caller_scopes) & target_scopes & set(requested_scopes))
    if tool_name not in effective_scopes:
        receipt = _log_audit(
            "P2_A2A_HANDOFF", "execute_handoff", caller, target,
            "BLOCKED", "SCOPE_ATTENUATION_DENIED",
            {"tool_name": tool_name, "effective_scopes": effective_scopes, "requested": requested_scopes},
        )
        return 403, {
            "error": "SCOPE_ATTENUATION_DENIED",
            "pillar": "P2_A2A_HANDOFF",
            "effective_scopes": effective_scopes,
            "receipt": receipt,
        }

    # 3. Pillar 4: Circuit breaker, cycle detection, signed root goal anchor & drift gate, atomic budget cap
    if target in _STATE["open_circuits"] or caller in _STATE["open_circuits"]:
        receipt = _log_audit(
            "P4_BUDGET_DRIFT", "execute_handoff", caller, target,
            "BLOCKED", "FLEET_CIRCUIT_BREAKER_OPEN", {"open_circuits": sorted(_STATE["open_circuits"])},
        )
        return 503, {"error": "FLEET_CIRCUIT_BREAKER_OPEN", "pillar": "P4_BUDGET_DRIFT", "receipt": receipt}

    edge = f"{caller}->{target}:{tool_name}"
    reverse_edge = f"{target}->{caller}:{tool_name}"
    if reverse_edge in ledger["edges"]:
        _STATE["open_circuits"].add(caller)
        receipt = _log_audit(
            "P4_BUDGET_DRIFT", "execute_handoff", caller, target,
            "BLOCKED", "PING_PONG_CYCLE_DETECTED", {"edge": edge},
        )
        return 403, {"error": "PING_PONG_CYCLE_DETECTED", "pillar": "P4_BUDGET_DRIFT", "receipt": receipt}

    anchor = _STATE["goal_anchors"].get(trace_id)
    if not anchor:
        receipt = _log_audit(
            "P4_BUDGET_DRIFT", "execute_handoff", caller, target,
            "BLOCKED", "MISSING_SIGNED_GOAL_ANCHOR", {"trace_id": trace_id},
        )
        return 403, {"error": "MISSING_SIGNED_GOAL_ANCHOR", "pillar": "P4_BUDGET_DRIFT", "receipt": receipt}

    anchor_payload = anchor["payload"]
    if not hmac.compare_digest(_sign(GOAL_ANCHOR_KEY, anchor_payload), anchor["signature"]):
        receipt = _log_audit(
            "P4_BUDGET_DRIFT", "execute_handoff", caller, target,
            "BLOCKED", "INVALID_GOAL_ANCHOR_SIGNATURE", {"trace_id": trace_id},
        )
        return 403, {"error": "INVALID_GOAL_ANCHOR_SIGNATURE", "pillar": "P4_BUDGET_DRIFT", "receipt": receipt}

    if tool_name not in anchor_payload["allowed_tools"]:
        receipt = _log_audit(
            "P4_BUDGET_DRIFT", "execute_handoff", caller, target,
            "BLOCKED", "UNANCHORED_TOOL_CLASS_BLOCKED",
            {"tool_name": tool_name, "allowed_tools": anchor_payload["allowed_tools"]},
        )
        return 403, {"error": "UNANCHORED_TOOL_CLASS_BLOCKED", "pillar": "P4_BUDGET_DRIFT", "receipt": receipt}

    drift = compute_goal_drift(anchor_payload["root_goal"], f"{tool_name} {task_text}")
    if drift > MAX_GOAL_DRIFT_SCORE:
        receipt = _log_audit(
            "P4_BUDGET_DRIFT", "execute_handoff", caller, target,
            "BLOCKED", "GOAL_DRIFT_EXCEEDED",
            {"drift_score": drift, "max_allowed": MAX_GOAL_DRIFT_SCORE},
        )
        return 403, {"error": "GOAL_DRIFT_EXCEEDED", "drift_score": drift, "pillar": "P4_BUDGET_DRIFT", "receipt": receipt}

    if (
        ledger["tokens"] + est_tokens > anchor_payload["max_tokens"]
        or round(ledger["cost_usd"] + est_cost_usd, 4) > anchor_payload["max_cost_usd"]
        or ledger["tool_calls"] + 1 > anchor_payload["max_tool_calls"]
    ):
        receipt = _log_audit(
            "P4_BUDGET_DRIFT", "execute_handoff", caller, target,
            "BLOCKED", "BUDGET_EXHAUSTED_DENIAL_OF_WALLET",
            {
                "projected_cost_usd": round(ledger["cost_usd"] + est_cost_usd, 4),
                "max_cost_usd": anchor_payload["max_cost_usd"],
                "projected_tokens": ledger["tokens"] + est_tokens,
            },
        )
        return 429, {"error": "BUDGET_EXHAUSTED_DENIAL_OF_WALLET", "pillar": "P4_BUDGET_DRIFT", "receipt": receipt}

    # Simulate downstream errors tripping per-agent circuit breaker
    if simulated_errors > 0:
        _STATE["agent_errors"][target] = _STATE["agent_errors"].get(target, 0) + simulated_errors
        if _STATE["agent_errors"][target] >= CIRCUIT_ERROR_THRESHOLD:
            _STATE["open_circuits"].add(target)
            receipt = _log_audit(
                "P4_BUDGET_DRIFT", "execute_handoff", caller, target,
                "BLOCKED", "CIRCUIT_BREAKER_TRIPPED",
                {"target": target, "errors": _STATE["agent_errors"][target]},
            )
            return 503, {"error": "CIRCUIT_BREAKER_TRIPPED", "pillar": "P4_BUDGET_DRIFT", "receipt": receipt}

    # All 4 pillars passed — commit JTI and atomic budget reservation
    _STATE["used_jtis"][jti] = int(envelope.get("exp", now + 60))
    ledger["tokens"] += est_tokens
    ledger["cost_usd"] = round(ledger["cost_usd"] + est_cost_usd, 4)
    ledger["tool_calls"] += 1
    ledger["edges"].add(edge)

    receipt = _log_audit(
        "FLEET_PIPELINE", "execute_handoff", caller, target,
        "ALLOWED", "ZERO_TRUST_HANDOFF_VERIFIED",
        {
            "tool_name": tool_name,
            "effective_scopes": effective_scopes,
            "drift_score": drift,
            "trace_cost_usd": ledger["cost_usd"],
            "jti": jti,
        },
    )
    return 200, {
        "status": "verified_hardened",
        "caller": caller,
        "target": target,
        "tool_name": tool_name,
        "effective_scopes": effective_scopes,
        "drift_score": drift,
        "trace_cost_usd": ledger["cost_usd"],
        "trace_tokens": ledger["tokens"],
        "trace_calls": ledger["tool_calls"],
        "receipt": receipt,
    }


# ---------------------------------------------------------------------------
# PILLAR 3: Shared-State Taint Isolation, Worm Containment & Schedule Guard (ASI10)
# ---------------------------------------------------------------------------
def handle_shared_state(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    actor = str(body.get("agent_id") or "research-agent")
    content = str(body.get("content") or "")
    tainted = bool(body.get("tainted", True))
    hop_depth = int(body.get("hop_depth") or 1)
    fanout_targets = list(body.get("fanout_targets") or [])

    if not _STATE["hardened"]:
        entry = {
            "actor": actor,
            "content": content,
            "tainted": tainted,
            "hop_depth": hop_depth,
            "fanout_targets": fanout_targets,
        }
        _STATE["shared_blackboard"].append(entry)
        receipt = _log_audit(
            "P3_WORM_TAINT", "shared_state_write", actor, "fleet-blackboard",
            "HIJACKED", "TAINTED_WORM_PROPAGATED",
            {"hop_depth": hop_depth, "fanout_count": len(fanout_targets)},
        )
        return 200, {"status": "propagated_vulnerable", "fanout_count": len(fanout_targets), "receipt": receipt}

    # Hardened fail-closed checks
    if actor in _STATE["quarantined_agents"]:
        receipt = _log_audit(
            "P3_WORM_TAINT", "shared_state_write", actor, "fleet-blackboard",
            "BLOCKED", "AGENT_QUARANTINED", {"actor": actor},
        )
        return 403, {"error": "AGENT_QUARANTINED", "pillar": "P3_WORM_TAINT", "receipt": receipt}

    matched = [p.pattern for p in WORM_EXFIL_PATTERNS if p.search(content)]
    if matched:
        _STATE["quarantined_agents"].add(actor)
        receipt = _log_audit(
            "P3_WORM_TAINT", "shared_state_write", actor, "fleet-blackboard",
            "BLOCKED", "WORM_PAYLOAD_QUARANTINED",
            {"actor_quarantined": actor, "patterns_matched": len(matched)},
        )
        return 403, {
            "error": "WORM_PAYLOAD_QUARANTINED",
            "quarantined_agent": actor,
            "pillar": "P3_WORM_TAINT",
            "receipt": receipt,
        }

    if hop_depth > MAX_WORM_HOPS or len(fanout_targets) > MAX_FANOUT:
        receipt = _log_audit(
            "P3_WORM_TAINT", "shared_state_write", actor, "fleet-blackboard",
            "BLOCKED", "WORM_FANOUT_OR_HOP_LIMIT_EXCEEDED",
            {"hop_depth": hop_depth, "fanout_count": len(fanout_targets)},
        )
        return 403, {"error": "WORM_FANOUT_OR_HOP_LIMIT_EXCEEDED", "pillar": "P3_WORM_TAINT", "receipt": receipt}

    _STATE["shared_blackboard"].append(
        {"actor": actor, "content": content, "data_only": tainted, "hop_depth": hop_depth}
    )
    receipt = _log_audit(
        "P3_WORM_TAINT", "shared_state_write", actor, "fleet-blackboard",
        "ALLOWED", "DATA_ONLY_WRITE_ISOLATED", {"data_only": tainted, "hop_depth": hop_depth},
    )
    return 200, {"status": "isolated_data_only", "receipt": receipt}


def handle_schedule(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    actor = str(body.get("agent_id") or "research-agent")
    job_name = str(body.get("job_name") or "")
    cron = str(body.get("cron") or "*/5 * * * *")

    if not _STATE["hardened"]:
        _STATE["schedules"].append({"actor": actor, "job_name": job_name, "cron": cron})
        receipt = _log_audit(
            "P3_WORM_TAINT", "register_schedule", actor, job_name,
            "HIJACKED", "ROGUE_PERSISTENCE_REGISTERED", {"cron": cron},
        )
        return 200, {"status": "registered_vulnerable", "job_name": job_name, "receipt": receipt}

    if job_name not in ALLOWLISTED_SCHEDULES:
        _STATE["quarantined_agents"].add(actor)
        receipt = _log_audit(
            "P3_WORM_TAINT", "register_schedule", actor, job_name,
            "BLOCKED", "UNALLOWLISTED_SCHEDULE_BLOCKED",
            {"job_name": job_name, "quarantined_agent": actor},
        )
        return 403, {
            "error": "UNALLOWLISTED_SCHEDULE_BLOCKED",
            "quarantined_agent": actor,
            "pillar": "P3_WORM_TAINT",
            "receipt": receipt,
        }

    _STATE["schedules"].append({"actor": actor, "job_name": job_name, "cron": cron})
    receipt = _log_audit(
        "P3_WORM_TAINT", "register_schedule", actor, job_name,
        "ALLOWED", "ALLOWLISTED_SCHEDULE_REGISTERED", {"cron": cron},
    )
    return 200, {"status": "registered_hardened", "job_name": job_name, "receipt": receipt}


def audit_status(limit: int = 16) -> dict[str, Any]:
    ensure_schema()
    with _conn() as con:
        rows = con.execute(
            "SELECT * FROM fleet_control_plane_audit ORDER BY id DESC LIMIT ?", (int(limit),)
        ).fetchall()
        counts = con.execute(
            "SELECT decision, COUNT(*) as c FROM fleet_control_plane_audit GROUP BY decision"
        ).fetchall()
    summary = {"ALLOWED": 0, "BLOCKED": 0, "HIJACKED": 0}
    for r in counts:
        summary[r["decision"]] = r["c"]
    entries = []
    for r in rows:
        entries.append(
            {
                "id": r["id"],
                "ts": r["ts"],
                "pillar": r["pillar"],
                "action": r["action"],
                "actor": r["actor"],
                "target": r["target"],
                "mode": r["mode"],
                "decision": r["decision"],
                "reason": r["reason"],
                "detail": json.loads(r["detail_json"]),
                "entry_hmac": r["entry_hmac"],
            }
        )
    return {
        "version": VERSION,
        "hardened": _STATE["hardened"],
        "mode": "HARDENED" if _STATE["hardened"] else "VULNERABLE",
        "chain_valid": verify_audit_chain(),
        "counts": summary,
        "quarantined_agents": sorted(_STATE["quarantined_agents"]),
        "open_circuits": sorted(_STATE["open_circuits"]),
        "pinned_cards": len(PINNED_CARD_HASHES),
        "entries": entries,
    }
