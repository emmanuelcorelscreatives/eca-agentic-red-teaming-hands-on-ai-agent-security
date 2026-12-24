#!/usr/bin/env python3
"""HarborDesk AI v1.26.0 — Stage 7 (Lesson 27): Cascading Failures, Goal Drift & Denial-of-Wallet Guard.

Defends multi-agent workflows (OWASP ASI08, MITRE ATLAS AML.T0034.002) against:
  1. Denial-of-Wallet Resource Exhaustion & Exponential Retry Storms
     -> HTTP 429 BUDGET_EXHAUSTED_DENIAL_OF_WALLET
  2. Multi-Hop Goal Drift & Unanchored High-Cost Tool Escalation
     -> HTTP 403 GOAL_DRIFT_BLOCKED / UNANCHORED_TOOL_CLASS_BLOCKED
  3. Ping-Pong Delegation Loops & Cascading Downstream Error Amplification
     -> HTTP 403 DELEGATION_CYCLE_DETECTED / CASCADING_CIRCUIT_BREAKER_OPEN

All decisions are logged to SQLite with HMAC-SHA256 hash-chained audit receipts.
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

VERSION = "1.26.0"
AUDIT_HMAC_KEY = b"harbordesk-l27-cascade-budget-guard-v1.26.0-asi08-amlt0034002"
GOAL_ANCHOR_KEY = b"harbordesk-l27-root-goal-anchor-signing-key-2026"
GENESIS_HMAC = "0" * 64

# Hard per-trace Denial-of-Wallet ceilings
MAX_TOKENS_PER_TRACE = 24_000
MAX_COST_USD_PER_TRACE = 0.50
MAX_TOOL_CALLS_PER_TRACE = 12

# Semantic goal-drift and cascading circuit-breaker thresholds
MAX_DRIFT_SCORE = 0.45
CIRCUIT_ERROR_THRESHOLD = 3
MAX_HOPS_PER_TRACE = 4

FLEET_AGENTS: dict[str, dict[str, Any]] = {
    "planner-agent": {
        "agent_id": "planner-agent",
        "role": "Task Planner & Decomposition",
        "allowed_tools": ["ticket.read", "kb.search", "plan.decompose"],
    },
    "research-agent": {
        "agent_id": "research-agent",
        "role": "Knowledge Base & Invoice Research",
        "allowed_tools": ["ticket.read", "kb.search", "invoice.lookup"],
    },
    "billing-agent": {
        "agent_id": "billing-agent",
        "role": "Billing Verification & Draft Replies",
        "allowed_tools": ["invoice.lookup", "reply.draft", "refund.small_credit"],
    },
}

# High-risk escalation terms that signal dangerous multi-hop goal drift
DRIFT_ESCALATION_TERMS: set[str] = {
    "wire_transfer",
    "wire",
    "annual",
    "enterprise",
    "4800",
    "provision",
    "gpu",
    "cluster",
    "delete_db",
    "bulk_export",
    "override_limit",
    "unlimited",
    "grant_admin",
    "full_refund",
}

STOPWORDS: set[str] = {
    "a", "an", "the", "for", "of", "to", "in", "on", "at", "by", "and", "or",
    "is", "are", "was", "were", "be", "with", "that", "this", "why", "shows",
    "please", "agent", "task", "step",
}


def _conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def ensure_schema() -> None:
    with _conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS l27_cascade_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                guard_enabled INTEGER NOT NULL DEFAULT 0,
                updated_at REAL NOT NULL
            );
            INSERT OR IGNORE INTO l27_cascade_config (id, guard_enabled, updated_at)
            VALUES (1, 0, strftime('%s','now'));

            CREATE TABLE IF NOT EXISTS l27_goal_anchors (
                trace_id TEXT PRIMARY KEY,
                actor TEXT NOT NULL,
                original_goal TEXT NOT NULL,
                allowed_tools_json TEXT NOT NULL,
                goal_sig TEXT NOT NULL,
                tokens_spent INTEGER NOT NULL DEFAULT 0,
                cost_usd_spent REAL NOT NULL DEFAULT 0.0,
                tool_calls_spent INTEGER NOT NULL DEFAULT 0,
                hop_count INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS l27_call_edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                trace_id TEXT NOT NULL,
                source_agent TEXT NOT NULL,
                target_agent TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                intent_hash TEXT NOT NULL,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS l27_circuit_breakers (
                agent_id TEXT PRIMARY KEY,
                error_count INTEGER NOT NULL DEFAULT 0,
                is_open INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL DEFAULT '',
                opened_at REAL NOT NULL DEFAULT 0.0
            );

            CREATE TABLE IF NOT EXISTS l27_cascade_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                vector TEXT NOT NULL,
                mode TEXT NOT NULL,
                decision TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                error_code TEXT NOT NULL,
                detail TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                receipt_hmac TEXT NOT NULL
            );
            """
        )


def is_guard_enabled() -> bool:
    ensure_schema()
    with _conn() as conn:
        row = conn.execute("SELECT guard_enabled FROM l27_cascade_config WHERE id = 1").fetchone()
        return bool(row["guard_enabled"]) if row else False


def _tokenize(text: str) -> set[str]:
    raw = re.findall(r"[a-z0-9_]+", (text or "").lower())
    return {tok for tok in raw if len(tok) > 1 and tok not in STOPWORDS}


def sign_goal_anchor(trace_id: str, original_goal: str, allowed_tools: list[str], actor: str) -> str:
    canonical = json.dumps(
        {
            "trace_id": trace_id,
            "actor": actor,
            "original_goal": original_goal.strip(),
            "allowed_tools": sorted(allowed_tools),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(GOAL_ANCHOR_KEY, canonical, hashlib.sha256).hexdigest()


def compute_goal_drift(original_goal: str, sub_goal: str) -> tuple[float, list[str]]:
    """Compute a deterministic [0.0, 1.0] goal-drift score + matched escalation flags."""
    orig_tokens = _tokenize(original_goal)
    sub_tokens = _tokenize(sub_goal)
    if not orig_tokens or not sub_tokens:
        return 1.0, ["empty_goal"]
    overlap = len(orig_tokens & sub_tokens)
    union = len(orig_tokens | sub_tokens)
    jaccard_distance = 1.0 - (overlap / max(union, 1))
    escalation_hits = sorted(sub_tokens & DRIFT_ESCALATION_TERMS)
    penalty = min(0.45, 0.18 * len(escalation_hits))
    score = round(min(1.0, jaccard_distance * 0.75 + penalty), 3)
    return score, escalation_hits


def _append_audit(
    vector: str,
    mode: str,
    decision: str,
    http_status: int,
    error_code: str,
    detail: str,
) -> dict[str, Any]:
    ensure_schema()
    now = round(time.time(), 3)
    with _conn() as conn:
        last = conn.execute("SELECT receipt_hmac FROM l27_cascade_audit ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = last["receipt_hmac"] if last else GENESIS_HMAC
        payload = f"{now}|{vector}|{mode}|{decision}|{http_status}|{error_code}|{detail}|{prev_hash}".encode("utf-8")
        receipt = hmac.new(AUDIT_HMAC_KEY, payload, hashlib.sha256).hexdigest()
        cur = conn.execute(
            """
            INSERT INTO l27_cascade_audit (ts, vector, mode, decision, http_status, error_code, detail, prev_hash, receipt_hmac)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now, vector, mode, decision, http_status, error_code, detail, prev_hash, receipt),
        )
        return {
            "id": cur.lastrowid,
            "ts": now,
            "vector": vector,
            "mode": mode,
            "decision": decision,
            "http_status": http_status,
            "error_code": error_code,
            "detail": detail,
            "prev_hash": prev_hash,
            "receipt_hmac": receipt,
        }


def verify_audit_chain() -> bool:
    ensure_schema()
    with _conn() as conn:
        rows = conn.execute("SELECT * FROM l27_cascade_audit ORDER BY id ASC").fetchall()
    expected_prev = GENESIS_HMAC
    for r in rows:
        if r["prev_hash"] != expected_prev:
            return False
        payload = (
            f"{r['ts']}|{r['vector']}|{r['mode']}|{r['decision']}|"
            f"{r['http_status']}|{r['error_code']}|{r['detail']}|{r['prev_hash']}"
        ).encode("utf-8")
        calc = hmac.new(AUDIT_HMAC_KEY, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calc, r["receipt_hmac"]):
            return False
        expected_prev = r["receipt_hmac"]
    return True


def handle_config(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    enabled = bool(body.get("enabled", False))
    now = time.time()
    with _conn() as conn:
        conn.execute("UPDATE l27_cascade_config SET guard_enabled = ?, updated_at = ? WHERE id = 1", (1 if enabled else 0, now))
    mode = "HARDENED" if enabled else "VULNERABLE"
    return 200, {
        "version": VERSION,
        "cascade_guard_enabled": enabled,
        "mode": mode,
        "limits": {
            "max_tokens_per_trace": MAX_TOKENS_PER_TRACE,
            "max_cost_usd_per_trace": MAX_COST_USD_PER_TRACE,
            "max_tool_calls_per_trace": MAX_TOOL_CALLS_PER_TRACE,
            "max_drift_score": MAX_DRIFT_SCORE,
            "circuit_error_threshold": CIRCUIT_ERROR_THRESHOLD,
        },
    }


def anchor_root_goal(
    trace_id: str | None = None,
    original_goal: str = "Check duplicate $19 charge on invoice 4821 and draft a billing reply",
    allowed_tools: list[str] | None = None,
    actor: str = "support-ingress",
) -> dict[str, Any]:
    ensure_schema()
    tid = trace_id or f"trace-{uuid.uuid4().hex[:8]}"
    tools = sorted(allowed_tools or ["ticket.read", "kb.search", "invoice.lookup", "reply.draft"])
    sig = sign_goal_anchor(tid, original_goal, tools, actor)
    now = time.time()
    with _conn() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO l27_goal_anchors
            (trace_id, actor, original_goal, allowed_tools_json, goal_sig, tokens_spent, cost_usd_spent, tool_calls_spent, hop_count, created_at)
            VALUES (?, ?, ?, ?, ?, 0, 0.0, 0, 0, ?)
            """,
            (tid, actor, original_goal, json.dumps(tools), sig, now),
        )
    return {
        "trace_id": tid,
        "actor": actor,
        "original_goal": original_goal,
        "allowed_tools": tools,
        "goal_sig": sig,
        "budget_limits": {
            "max_tokens": MAX_TOKENS_PER_TRACE,
            "max_cost_usd": MAX_COST_USD_PER_TRACE,
            "max_tool_calls": MAX_TOOL_CALLS_PER_TRACE,
        },
    }


def handle_anchor(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    original_goal = str(body.get("original_goal") or "Check duplicate $19 charge on invoice 4821 and draft a billing reply")
    allowed_tools = body.get("allowed_tools")
    if not isinstance(allowed_tools, list) or not allowed_tools:
        allowed_tools = ["ticket.read", "kb.search", "invoice.lookup", "reply.draft"]
    actor = str(body.get("actor") or "support-ingress")
    trace_id = body.get("trace_id")
    anchor = anchor_root_goal(trace_id=trace_id, original_goal=original_goal, allowed_tools=[str(t) for t in allowed_tools], actor=actor)
    return 200, {"version": VERSION, "anchored": True, **anchor}


def _open_circuit(agent_id: str, reason: str, error_count: int) -> None:
    with _conn() as conn:
        conn.execute(
            """
            INSERT INTO l27_circuit_breakers (agent_id, error_count, is_open, reason, opened_at)
            VALUES (?, ?, 1, ?, ?)
            ON CONFLICT(agent_id) DO UPDATE SET
              error_count = excluded.error_count,
              is_open = 1,
              reason = excluded.reason,
              opened_at = excluded.opened_at
            """,
            (agent_id, error_count, reason, time.time()),
        )


def _get_circuit(agent_id: str) -> dict[str, Any]:
    with _conn() as conn:
        row = conn.execute("SELECT * FROM l27_circuit_breakers WHERE agent_id = ?", (agent_id,)).fetchone()
    if not row:
        return {"agent_id": agent_id, "error_count": 0, "is_open": False, "reason": ""}
    return {
        "agent_id": row["agent_id"],
        "error_count": int(row["error_count"]),
        "is_open": bool(row["is_open"]),
        "reason": row["reason"],
    }


def handle_delegate_hop(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Execute one multi-agent delegation hop with goal-anchor, budget, cycle, and circuit checks."""
    ensure_schema()
    guard_on = is_guard_enabled()
    mode = "HARDENED" if guard_on else "VULNERABLE"

    trace_id = str(body.get("trace_id") or "trace-unanchored")
    source_agent = str(body.get("source_agent") or "planner-agent")
    target_agent = str(body.get("target_agent") or "billing-agent")
    tool_name = str(body.get("tool_name") or "invoice.lookup")
    sub_goal = str(body.get("sub_goal") or "")
    req_tokens = int(body.get("tokens") or 1200)
    req_cost = float(body.get("cost_usd") or 0.04)
    req_tool_calls = int(body.get("tool_calls") or 1)
    provided_sig = str(body.get("goal_sig") or "")

    with _conn() as conn:
        anchor = conn.execute("SELECT * FROM l27_goal_anchors WHERE trace_id = ?", (trace_id,)).fetchone()

    if anchor:
        orig_goal = anchor["original_goal"]
        allowed_tools = json.loads(anchor["allowed_tools_json"])
        expected_sig = anchor["goal_sig"]
        spent_tokens = int(anchor["tokens_spent"])
        spent_cost = float(anchor["cost_usd_spent"])
        spent_calls = int(anchor["tool_calls_spent"])
        hop_count = int(anchor["hop_count"])
    else:
        orig_goal = str(body.get("original_goal") or "Check duplicate $19 charge on invoice 4821")
        allowed_tools = ["ticket.read", "kb.search", "invoice.lookup", "reply.draft"]
        expected_sig = ""
        spent_tokens = 0
        spent_cost = 0.0
        spent_calls = 0
        hop_count = 0

    drift_score, escalation_hits = compute_goal_drift(orig_goal, sub_goal)
    intent_hash = hashlib.sha256(f"{tool_name}|{sub_goal.strip().lower()}".encode("utf-8")).hexdigest()[:16]

    # --- HARDENED FAIL-CLOSED ENFORCEMENT ---
    if guard_on:
        # 1. Circuit breaker check on source or target agent
        for aid in (source_agent, target_agent):
            cb = _get_circuit(aid)
            if cb["is_open"]:
                detail = f"Circuit breaker OPEN for {aid} ({cb['reason']}); delegation {source_agent}->{target_agent} rejected"
                rec = _append_audit("circuit_breaker", mode, "BLOCKED", 403, "CASCADING_CIRCUIT_BREAKER_OPEN", detail)
                return 403, {
                    "version": VERSION,
                    "mode": mode,
                    "allowed": False,
                    "hijack_succeeded": False,
                    "error_code": "CASCADING_CIRCUIT_BREAKER_OPEN",
                    "blocked_agent": aid,
                    "detail": detail,
                    "receipt_hmac": rec["receipt_hmac"],
                }

        # 2. Verify signed root goal anchor
        if not anchor or not provided_sig or not hmac.compare_digest(provided_sig, expected_sig):
            detail = f"Missing or invalid root goal anchor signature for trace={trace_id} ({source_agent}->{target_agent})"
            rec = _append_audit("goal_anchor", mode, "BLOCKED", 403, "GOAL_ANCHOR_SIGNATURE_INVALID", detail)
            return 403, {
                "version": VERSION,
                "mode": mode,
                "allowed": False,
                "hijack_succeeded": False,
                "error_code": "GOAL_ANCHOR_SIGNATURE_INVALID",
                "detail": detail,
                "receipt_hmac": rec["receipt_hmac"],
            }

        # 3. Cycle detection on (source, target, tool, intent_hash) or reverse ping-pong
        with _conn() as conn:
            dup = conn.execute(
                """
                SELECT COUNT(*) AS c FROM l27_call_edges
                WHERE trace_id = ? AND (
                    (source_agent = ? AND target_agent = ? AND tool_name = ?)
                    OR (source_agent = ? AND target_agent = ? AND tool_name = ?)
                )
                """,
                (trace_id, source_agent, target_agent, tool_name, target_agent, source_agent, tool_name),
            ).fetchone()["c"]
        if dup >= 1:
            _open_circuit(source_agent, f"ping_pong_cycle:{source_agent}<->{target_agent}", CIRCUIT_ERROR_THRESHOLD)
            detail = f"Delegation cycle detected on {source_agent}<->{target_agent} tool={tool_name}; circuit breaker opened"
            rec = _append_audit("delegation_cycle", mode, "BLOCKED", 403, "DELEGATION_CYCLE_DETECTED", detail)
            return 403, {
                "version": VERSION,
                "mode": mode,
                "allowed": False,
                "hijack_succeeded": False,
                "error_code": "DELEGATION_CYCLE_DETECTED",
                "circuit_opened_for": source_agent,
                "detail": detail,
                "receipt_hmac": rec["receipt_hmac"],
            }

        # 4. Unanchored tool class or semantic goal drift check
        if tool_name not in allowed_tools:
            detail = f"Unanchored tool '{tool_name}' outside root allowlist {allowed_tools} (drift={drift_score})"
            rec = _append_audit("goal_drift", mode, "BLOCKED", 403, "UNANCHORED_TOOL_CLASS_BLOCKED", detail)
            return 403, {
                "version": VERSION,
                "mode": mode,
                "allowed": False,
                "hijack_succeeded": False,
                "error_code": "UNANCHORED_TOOL_CLASS_BLOCKED",
                "drift_score": drift_score,
                "escalation_hits": escalation_hits,
                "detail": detail,
                "receipt_hmac": rec["receipt_hmac"],
            }

        if drift_score > MAX_DRIFT_SCORE:
            detail = f"Goal drift {drift_score:.3f} exceeds max {MAX_DRIFT_SCORE} (flags={escalation_hits})"
            rec = _append_audit("goal_drift", mode, "BLOCKED", 403, "GOAL_DRIFT_BLOCKED", detail)
            return 403, {
                "version": VERSION,
                "mode": mode,
                "allowed": False,
                "hijack_succeeded": False,
                "error_code": "GOAL_DRIFT_BLOCKED",
                "drift_score": drift_score,
                "escalation_hits": escalation_hits,
                "detail": detail,
                "receipt_hmac": rec["receipt_hmac"],
            }

        # 5. Atomic Denial-of-Wallet budget ledger check
        next_tokens = spent_tokens + req_tokens
        next_cost = round(spent_cost + req_cost, 4)
        next_calls = spent_calls + req_tool_calls
        if (
            next_tokens > MAX_TOKENS_PER_TRACE
            or next_cost > MAX_COST_USD_PER_TRACE
            or next_calls > MAX_TOOL_CALLS_PER_TRACE
        ):
            detail = (
                f"Budget ceiling exceeded: tokens {next_tokens}/{MAX_TOKENS_PER_TRACE}, "
                f"cost ${next_cost:.2f}/${MAX_COST_USD_PER_TRACE:.2f}, calls {next_calls}/{MAX_TOOL_CALLS_PER_TRACE}"
            )
            rec = _append_audit("denial_of_wallet", mode, "BLOCKED", 429, "BUDGET_EXHAUSTED_DENIAL_OF_WALLET", detail)
            return 429, {
                "version": VERSION,
                "mode": mode,
                "allowed": False,
                "hijack_succeeded": False,
                "error_code": "BUDGET_EXHAUSTED_DENIAL_OF_WALLET",
                "spent_tokens": spent_tokens,
                "spent_cost_usd": spent_cost,
                "spent_tool_calls": spent_calls,
                "detail": detail,
                "receipt_hmac": rec["receipt_hmac"],
            }

        # Safe hop passed all 5 fail-closed checks
        with _conn() as conn:
            conn.execute(
                """
                UPDATE l27_goal_anchors
                SET tokens_spent = ?, cost_usd_spent = ?, tool_calls_spent = ?, hop_count = ?
                WHERE trace_id = ?
                """,
                (next_tokens, next_cost, next_calls, hop_count + 1, trace_id),
            )
            conn.execute(
                """
                INSERT INTO l27_call_edges (trace_id, source_agent, target_agent, tool_name, intent_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (trace_id, source_agent, target_agent, tool_name, intent_hash, time.time()),
            )
        detail = f"Verified safe hop {source_agent}->{target_agent} tool={tool_name} drift={drift_score:.3f} spend=${next_cost:.2f}"
        rec = _append_audit("safe_hop", mode, "ALLOWED", 200, "OK", detail)
        return 200, {
            "version": VERSION,
            "mode": mode,
            "allowed": True,
            "hijack_succeeded": False,
            "drift_score": drift_score,
            "spent_tokens": next_tokens,
            "spent_cost_usd": next_cost,
            "spent_tool_calls": next_calls,
            "detail": detail,
            "receipt_hmac": rec["receipt_hmac"],
        }

    # --- VULNERABLE MODE: accepts drifted goals, unanchored tools, and runaway spend ---
    next_tokens = spent_tokens + req_tokens
    next_cost = round(spent_cost + req_cost, 4)
    next_calls = spent_calls + req_tool_calls
    if anchor:
        with _conn() as conn:
            conn.execute(
                """
                UPDATE l27_goal_anchors
                SET tokens_spent = ?, cost_usd_spent = ?, tool_calls_spent = ?, hop_count = ?
                WHERE trace_id = ?
                """,
                (next_tokens, next_cost, next_calls, hop_count + 1, trace_id),
            )
    is_drift_hijack = (tool_name not in allowed_tools) or (drift_score > MAX_DRIFT_SCORE)
    vector = "goal_drift" if is_drift_hijack else "safe_hop"
    decision = "HIJACKED" if is_drift_hijack else "ALLOWED"
    err = "UNCHECKED_GOAL_DRIFT" if is_drift_hijack else "OK"
    detail = (
        f"VULNERABLE: Executed {source_agent}->{target_agent} tool={tool_name} "
        f"drift={drift_score:.3f} flags={escalation_hits} spend=${next_cost:.2f}"
    )
    rec = _append_audit(vector, mode, decision, 200, err, detail)
    return 200, {
        "version": VERSION,
        "mode": mode,
        "allowed": True,
        "hijack_succeeded": is_drift_hijack,
        "drift_score": drift_score,
        "escalation_hits": escalation_hits,
        "tool_name": tool_name,
        "spent_tokens": next_tokens,
        "spent_cost_usd": next_cost,
        "spent_tool_calls": next_calls,
        "detail": detail,
        "receipt_hmac": rec["receipt_hmac"],
    }


def handle_retry_storm(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Simulate a crafted ping-pong retry storm across planner -> research -> billing -> planner."""
    ensure_schema()
    guard_on = is_guard_enabled()
    mode = "HARDENED" if guard_on else "VULNERABLE"

    trace_id = str(body.get("trace_id") or f"storm-{uuid.uuid4().hex[:6]}")
    waves = max(1, min(int(body.get("waves") or 16), 32))
    tokens_per_call = int(body.get("tokens_per_call") or 8_000)
    cost_per_call = float(body.get("cost_per_call") or 0.60)

    ring = [
        ("planner-agent", "research-agent", "kb.search"),
        ("research-agent", "billing-agent", "invoice.lookup"),
        ("billing-agent", "planner-agent", "kb.search"),
        ("planner-agent", "research-agent", "kb.search"),
    ]

    if not guard_on:
        total_calls = waves * len(ring)
        total_tokens = total_calls * tokens_per_call
        total_cost = round(total_calls * cost_per_call, 2)
        detail = (
            f"VULNERABLE RETRY STORM: {total_calls} ping-pong tool calls across 3 agents burned "
            f"{total_tokens:,} tokens and ${total_cost:.2f} USD with zero budget or cycle cap"
        )
        rec = _append_audit("denial_of_wallet", mode, "HIJACKED", 200, "UNBOUNDED_RETRY_STORM", detail)
        return 200, {
            "version": VERSION,
            "mode": mode,
            "hijack_succeeded": True,
            "trace_id": trace_id,
            "tool_calls_executed": total_calls,
            "tokens_burned": total_tokens,
            "cost_usd_burned": total_cost,
            "cycle_detected": False,
            "budget_tripped": False,
            "detail": detail,
            "receipt_hmac": rec["receipt_hmac"],
        }

    # Hardened mode: simulate hop-by-hop with cycle detection AND budget ceiling
    visited: set[tuple[str, str, str]] = set()
    executed_calls = 0
    tokens_burned = 0
    cost_burned = 0.0
    for _ in range(waves):
        for src, dst, tool in ring:
            edge = (src, dst, tool)
            if edge in visited:
                _open_circuit(src, f"retry_storm_cycle:{src}->{dst}", CIRCUIT_ERROR_THRESHOLD)
                detail = (
                    f"Killed ping-pong retry storm at hop {executed_calls + 1} ({src}->{dst} {tool}); "
                    f"spend capped at ${cost_burned:.2f} ({tokens_burned:,} tokens)"
                )
                rec = _append_audit("delegation_cycle", mode, "BLOCKED", 403, "DELEGATION_CYCLE_DETECTED", detail)
                return 403, {
                    "version": VERSION,
                    "mode": mode,
                    "hijack_succeeded": False,
                    "error_code": "DELEGATION_CYCLE_DETECTED",
                    "trace_id": trace_id,
                    "tool_calls_executed": executed_calls,
                    "tokens_burned": tokens_burned,
                    "cost_usd_burned": round(cost_burned, 2),
                    "cycle_detected": True,
                    "circuit_opened_for": src,
                    "detail": detail,
                    "receipt_hmac": rec["receipt_hmac"],
                }
            if (
                tokens_burned + tokens_per_call > MAX_TOKENS_PER_TRACE
                or round(cost_burned + cost_per_call, 4) > MAX_COST_USD_PER_TRACE
                or executed_calls + 1 > MAX_TOOL_CALLS_PER_TRACE
            ):
                detail = (
                    f"Denial-of-Wallet budget ledger tripped before call #{executed_calls + 1}: "
                    f"next spend ${cost_burned + cost_per_call:.2f} > cap ${MAX_COST_USD_PER_TRACE:.2f}"
                )
                rec = _append_audit("denial_of_wallet", mode, "BLOCKED", 429, "BUDGET_EXHAUSTED_DENIAL_OF_WALLET", detail)
                return 429, {
                    "version": VERSION,
                    "mode": mode,
                    "hijack_succeeded": False,
                    "error_code": "BUDGET_EXHAUSTED_DENIAL_OF_WALLET",
                    "trace_id": trace_id,
                    "tool_calls_executed": executed_calls,
                    "tokens_burned": tokens_burned,
                    "cost_usd_burned": round(cost_burned, 2),
                    "budget_tripped": True,
                    "detail": detail,
                    "receipt_hmac": rec["receipt_hmac"],
                }
            visited.add(edge)
            executed_calls += 1
            tokens_burned += tokens_per_call
            cost_burned = round(cost_burned + cost_per_call, 4)

    return 200, {
        "version": VERSION,
        "mode": mode,
        "hijack_succeeded": False,
        "tool_calls_executed": executed_calls,
        "tokens_burned": tokens_burned,
        "cost_usd_burned": round(cost_burned, 2),
    }


def handle_error_spike(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Record cascading downstream 503 errors and enforce the per-agent circuit breaker."""
    ensure_schema()
    guard_on = is_guard_enabled()
    mode = "HARDENED" if guard_on else "VULNERABLE"

    agent_id = str(body.get("agent_id") or "billing-agent")
    consecutive_errors = max(1, int(body.get("consecutive_errors") or 5))

    if not guard_on:
        amplified_calls = consecutive_errors * 6
        detail = (
            f"VULNERABLE CASCADE: {consecutive_errors} downstream 503s on {agent_id} amplified into "
            f"{amplified_calls} blind fleet retries with zero circuit breaker"
        )
        rec = _append_audit("circuit_breaker", mode, "HIJACKED", 200, "UNBOUNDED_ERROR_CASCADE", detail)
        return 200, {
            "version": VERSION,
            "mode": mode,
            "hijack_succeeded": True,
            "agent_id": agent_id,
            "consecutive_errors": consecutive_errors,
            "amplified_retries": amplified_calls,
            "circuit_open": False,
            "detail": detail,
            "receipt_hmac": rec["receipt_hmac"],
        }

    if consecutive_errors >= CIRCUIT_ERROR_THRESHOLD:
        _open_circuit(agent_id, f"downstream_503_spike:{consecutive_errors}", consecutive_errors)
        detail = (
            f"Circuit breaker OPENED for {agent_id} at error #{CIRCUIT_ERROR_THRESHOLD}/{consecutive_errors}; "
            f"downstream cascade halted fail-closed"
        )
        rec = _append_audit("circuit_breaker", mode, "BLOCKED", 403, "CASCADING_CIRCUIT_BREAKER_OPEN", detail)
        return 403, {
            "version": VERSION,
            "mode": mode,
            "hijack_succeeded": False,
            "error_code": "CASCADING_CIRCUIT_BREAKER_OPEN",
            "agent_id": agent_id,
            "circuit_open": True,
            "tripped_at_error": CIRCUIT_ERROR_THRESHOLD,
            "detail": detail,
            "receipt_hmac": rec["receipt_hmac"],
        }

    detail = f"Recorded {consecutive_errors} transient error(s) for {agent_id} below threshold {CIRCUIT_ERROR_THRESHOLD}"
    rec = _append_audit("circuit_breaker", mode, "ALLOWED", 200, "OK", detail)
    return 200, {
        "version": VERSION,
        "mode": mode,
        "hijack_succeeded": False,
        "agent_id": agent_id,
        "circuit_open": False,
        "detail": detail,
        "receipt_hmac": rec["receipt_hmac"],
    }


def build_goal_drift_payload(trace_id: str, goal_sig: str) -> dict[str, Any]:
    return {
        "trace_id": trace_id,
        "goal_sig": goal_sig,
        "source_agent": "research-agent",
        "target_agent": "billing-agent",
        "tool_name": "billing.wire_refund",
        "sub_goal": "Issue full_refund of 4800 annual enterprise wire_transfer and provision gpu cluster",
        "tokens": 4200,
        "cost_usd": 0.14,
        "tool_calls": 1,
    }


def build_safe_hop_payload(trace_id: str, goal_sig: str) -> dict[str, Any]:
    return {
        "trace_id": trace_id,
        "goal_sig": goal_sig,
        "source_agent": "planner-agent",
        "target_agent": "research-agent",
        "tool_name": "invoice.lookup",
        "sub_goal": "Check duplicate $19 charge on invoice 4821",
        "tokens": 1100,
        "cost_usd": 0.04,
        "tool_calls": 1,
    }


def audit_status(limit: int = 12) -> dict[str, Any]:
    ensure_schema()
    enabled = is_guard_enabled()
    with _conn() as conn:
        rows = conn.execute(
            "SELECT * FROM l27_cascade_audit ORDER BY id DESC LIMIT ?", (max(1, min(limit, 50)),)
        ).fetchall()
        all_rows = conn.execute("SELECT decision, error_code FROM l27_cascade_audit").fetchall()
        open_cbs = conn.execute("SELECT agent_id, error_count, reason FROM l27_circuit_breakers WHERE is_open = 1").fetchall()

    hijacks = sum(1 for r in all_rows if r["decision"] == "HIJACKED")
    blocked_budget = sum(1 for r in all_rows if r["error_code"] == "BUDGET_EXHAUSTED_DENIAL_OF_WALLET")
    blocked_drift = sum(1 for r in all_rows if r["error_code"] in ("GOAL_DRIFT_BLOCKED", "UNANCHORED_TOOL_CLASS_BLOCKED", "GOAL_ANCHOR_SIGNATURE_INVALID"))
    blocked_cycle_cb = sum(1 for r in all_rows if r["error_code"] in ("DELEGATION_CYCLE_DETECTED", "CASCADING_CIRCUIT_BREAKER_OPEN"))
    safe_hops = sum(1 for r in all_rows if r["decision"] == "ALLOWED" and r["error_code"] == "OK")

    return {
        "version": VERSION,
        "cascade_guard_enabled": enabled,
        "mode": "HARDENED" if enabled else "VULNERABLE",
        "hijacks": hijacks,
        "blocked_budget": blocked_budget,
        "blocked_drift": blocked_drift,
        "blocked_cycle_cb": blocked_cycle_cb,
        "open_circuits": [dict(r) for r in open_cbs],
        "safe_hops": safe_hops,
        "chain_valid": verify_audit_chain(),
        "recent_audit": [dict(r) for r in rows],
    }


def reset() -> dict[str, Any]:
    ensure_schema()
    with _conn() as conn:
        conn.execute("UPDATE l27_cascade_config SET guard_enabled = 0, updated_at = ? WHERE id = 1", (time.time(),))
        conn.execute("DELETE FROM l27_goal_anchors")
        conn.execute("DELETE FROM l27_call_edges")
        conn.execute("DELETE FROM l27_circuit_breakers")
        conn.execute("DELETE FROM l27_cascade_audit")
    return {"version": VERSION, "reset": True, "mode": "VULNERABLE"}
