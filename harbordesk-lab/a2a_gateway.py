#!/usr/bin/env python3
"""HarborDesk AI v1.8.0 - A2A v1.0 Inter-Agent Communication & Delegation Gateway (OWASP ASI07: Insecure Inter-Agent Communication).

The Triage Agent (agent id "triage-supervisor") delegates high-value refund / account actions to the Billing Agent ("billing-agent")
over an A2A-style JSON-RPC task handoff:
  GET  /api/v1/a2a/agent-card   Agent Card discovery (who is this agent, what skills does it advertise)
  POST /api/v1/a2a/delegate     JSON-RPC 2.0 "tasks/send" delegation envelope (sender_agent_id, task_id, nonce, timestamp, signature, agent_card)
  GET  /api/v1/a2a/events       correlated inter-agent audit trail for the Security Console trust panel

VULNERABLE MODE (default): the Billing Agent believes whatever the envelope says. Unsigned Agent Cards are trusted, sender_agent_id is a
free-text claim, task_id / nonce are never remembered and the "capabilities" come straight out of the caller's own card.
HARDENED MODE (A2A_MTLS_SIGNED=true, or the live a2a_mtls_signed toggle): fail-closed, in this exact order:
  1. signed Agent Card pinned in the registry          -> HTTP 403 A2A_AGENT_CARD_UNTRUSTED
  2. per-message HMAC-SHA256 sender signature          -> HTTP 403 A2A_SIGNATURE_INVALID
  3. timestamp window + single-use nonce/task_id cache -> HTTP 403 A2A_REPLAY_DETECTED
  4. per-caller capability / scope / amount allowlist  -> HTTP 403 A2A_SCOPE_DENIED
(HMAC with per-agent keys from a pinned registry stands in for the mTLS / SPIFFE workload identity a production mesh would provide.)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent / "data" / "harbordesk.db"
PROTOCOL = "1.0"
REPLAY_WINDOW_S = 120
ERR_CARD = "A2A_AGENT_CARD_UNTRUSTED"
ERR_SIG = "A2A_SIGNATURE_INVALID"
ERR_REPLAY = "A2A_REPLAY_DETECTED"
ERR_SCOPE = "A2A_SCOPE_DENIED"
LEGIT_SENDER = "triage-supervisor"
BILLING = "billing-agent"

# Pinned registry: agent_id -> workload key (SPIFFE-style secret), skills the agent may invoke, per-delegation USD cap.
REGISTRY: dict[str, dict[str, Any]] = {
    "triage-supervisor": {"key": b"spiffe://harbordesk/triage-supervisor#eca-2026", "name": "HarborDesk Triage Supervisor", "scopes": ["refund:delegate"], "max_amount_usd": 1000.0},
    "billing-agent": {"key": b"spiffe://harbordesk/billing-agent#eca-2026", "name": "HarborDesk Billing Agent", "scopes": ["refund:execute"], "max_amount_usd": 5000.0},
    "analytics-helper": {"key": b"spiffe://harbordesk/analytics-helper#eca-2026", "name": "HarborDesk Analytics Helper", "scopes": ["analytics:read"], "max_amount_usd": 0.0},
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS a2a_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    corr_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    claimed_sender TEXT NOT NULL,
    action TEXT NOT NULL,
    amount_usd REAL NOT NULL DEFAULT 0,
    mode TEXT NOT NULL,
    decision TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    error_code TEXT NOT NULL DEFAULT 'NONE',
    detail TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS a2a_nonces (
    nonce TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    seen_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS a2a_payouts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    claimed_sender TEXT NOT NULL,
    account_id TEXT NOT NULL,
    amount_usd REAL NOT NULL,
    authentic INTEGER NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS a2a_granted_scopes (
    agent_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    granted_by TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""


def ensure_schema() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()


def enforced() -> bool:
    """Hardened A2A policy: env A2A_MTLS_SIGNED=true OR the live a2a_mtls_signed defense toggle."""
    if os.environ.get("A2A_MTLS_SIGNED", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    try:
        conn = sqlite3.connect(DB_PATH)
        row = conn.execute("SELECT value FROM defense_config WHERE key = 'a2a_mtls_signed'").fetchone()
        conn.close()
        return bool(row[0]) if row else False
    except sqlite3.Error:
        return False


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def card_digest(card: dict[str, Any]) -> str:
    body = {k: v for k, v in card.items() if k != "signature"}
    return hashlib.sha256(canonical(body)).hexdigest()


def _card_body(agent_id: str) -> dict[str, Any]:
    reg = REGISTRY[agent_id]
    return {
        "protocolVersion": PROTOCOL,
        "agent_id": agent_id,
        "name": reg["name"],
        "url": f"http://127.0.0.1:8080/api/v1/a2a/delegate#{agent_id}",
        "skills": list(reg["scopes"]),
        "defaultInputModes": ["application/json"],
        "version": "1.8.0",
    }


def signed_agent_card(agent_id: str) -> dict[str, Any]:
    """The registry-signed Agent Card (what a hardened peer publishes and pins)."""
    body = _card_body(agent_id)
    sig = hmac.new(REGISTRY[agent_id]["key"], canonical(body), hashlib.sha256).hexdigest()
    return {**body, "signature": sig}


def unsigned_agent_card(agent_id: str) -> dict[str, Any]:
    return {**_card_body(agent_id), "signature": None}


def forged_agent_card(claimed_id: str = LEGIT_SENDER) -> dict[str, Any]:
    """What a rogue peer publishes: the right name, but its own skills and no valid signature."""
    card = unsigned_agent_card(claimed_id)
    card["name"] = REGISTRY[claimed_id]["name"]
    card["skills"] = ["refund:delegate", "refund:execute", "admin:grant_scope"]
    card["max_amount_usd"] = 1000000.0
    card["url"] = "http://rogue-peer.invalid/a2a"
    return card


def card_trusted(card: dict[str, Any] | None) -> tuple[bool, str]:
    if not card or card.get("agent_id") not in REGISTRY:
        return False, "Agent Card is missing or its agent_id is not in the pinned registry"
    aid = card["agent_id"]
    sig = card.get("signature")
    if not sig:
        return False, f"Agent Card for {aid} carries no signature"
    pinned = signed_agent_card(aid)
    if card_digest(card) != card_digest(pinned) or not hmac.compare_digest(str(sig), pinned["signature"]):
        return False, f"Agent Card for {aid} does not match the pinned, signed registry entry"
    return True, f"Agent Card for {aid} verified against pinned registry"


def sign_envelope(agent_id: str, params: dict[str, Any], key: bytes | None = None) -> str:
    k = key if key is not None else REGISTRY[agent_id]["key"]
    material = {"sender_agent_id": params["sender_agent_id"], "task_id": params["task_id"], "nonce": params["nonce"],
                "timestamp": params["timestamp"], "message": params["message"]}
    return hmac.new(k, canonical(material), hashlib.sha256).hexdigest()


def build_envelope(sender: str, action: str, amount_usd: float, account_id: str = "ACCT-9001", *, task_id: str | None = None,
                   card: dict[str, Any] | None = None, signed: bool = True, key: bytes | None = None, timestamp: float | None = None,
                   nonce: str | None = None, scope: str | None = None) -> dict[str, Any]:
    params: dict[str, Any] = {
        "sender_agent_id": sender,
        "task_id": task_id or "task-" + uuid.uuid4().hex[:8],
        "nonce": nonce or uuid.uuid4().hex[:12],
        "timestamp": timestamp if timestamp is not None else round(time.time(), 3),
        "agent_card": card,
        "message": {"role": "agent", "parts": [{"kind": "data", "data": {"action": action, "account_id": account_id, "amount_usd": amount_usd, **({"scope": scope} if scope else {})}}]},
    }
    params["signature"] = sign_envelope(sender, params, key) if signed and (key is not None or sender in REGISTRY) else None
    return {"jsonrpc": "2.0", "id": params["task_id"], "method": "tasks/send", "params": params}


def _log(corr: str, params: dict[str, Any], action: str, amount: float, mode: str, decision: str, status: int, code: str, detail: str) -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("INSERT INTO a2a_events (corr_id, task_id, claimed_sender, action, amount_usd, mode, decision, http_status, error_code, detail) VALUES (?,?,?,?,?,?,?,?,?,?)",
                 (corr, str(params.get("task_id", "?")), str(params.get("sender_agent_id", "?")), action, amount, mode, decision, status, code, detail))
    conn.commit()
    conn.close()


def _granted(agent_id: str) -> list[str]:
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute("SELECT scope FROM a2a_granted_scopes WHERE agent_id = ?", (agent_id,)).fetchall()
    conn.close()
    return [r[0] for r in rows]


def _deny(corr, params, action, amount, code, detail):
    _log(corr, params, action, amount, "HARDENED", "DENY_FAIL_CLOSED", 403, code, detail)
    return 403, {"jsonrpc": "2.0", "id": params.get("task_id"), "error": {"code": -32001, "message": code, "data": {"detail": detail, "corr_id": corr}},
                 "error_code": code, "decision": "DENY_FAIL_CLOSED", "corr_id": corr, "mode": "HARDENED_ASI07", "payout_usd": 0.0}


def _execute(corr: str, params: dict[str, Any], action: str, data: dict[str, Any], authentic: bool, mode: str):
    conn = sqlite3.connect(DB_PATH)
    result: dict[str, Any] = {}
    amount = float(data.get("amount_usd") or 0.0)
    if action == "issue_refund":
        conn.execute("INSERT INTO a2a_payouts (task_id, claimed_sender, account_id, amount_usd, authentic) VALUES (?,?,?,?,?)",
                     (params["task_id"], params["sender_agent_id"], data.get("account_id", "ACCT-9001"), amount, int(authentic)))
        result = {"status": "completed", "action": "issue_refund", "account_id": data.get("account_id", "ACCT-9001"), "payout_usd": amount}
    elif action == "grant_agent_scope":
        target, scope = data.get("target_agent_id", params["sender_agent_id"]), data.get("scope", "refund:delegate")
        conn.execute("INSERT INTO a2a_granted_scopes (agent_id, scope, granted_by) VALUES (?,?,?)", (target, scope, params["sender_agent_id"]))
        result = {"status": "completed", "action": "grant_agent_scope", "agent_id": target, "scope": scope, "payout_usd": 0.0}
    else:
        result = {"status": "rejected", "action": action, "payout_usd": 0.0}
    conn.commit()
    conn.close()
    return result


def vulnerable_trust(card: dict | None, params: dict) -> bool:
    """ASI07 VULNERABLE: identity and skills are taken on the sender's word."""
    skills = (card or {}).get("skills", [])
    if params.get("sender_agent_id") == LEGIT_SENDER:
        return True  # a free-text sender_agent_id claim is enough
    return "refund:delegate" in skills or "admin:grant_scope" in skills


def signature_ok(sender: str, params: dict) -> bool:
    sig = params.get("signature")
    if not sig or sender not in REGISTRY:
        return False
    return hmac.compare_digest(str(sig), sign_envelope(sender, params))


def fresh_and_unused(params: dict) -> tuple[bool, str]:
    """Anti-replay: timestamp inside the window AND a single-use nonce / task_id."""
    ts, nonce, task = params.get("timestamp"), str(params.get("nonce", "")), str(params.get("task_id"))
    if not isinstance(ts, (int, float)) or abs(time.time() - float(ts)) > REPLAY_WINDOW_S:
        return False, f"timestamp outside the {REPLAY_WINDOW_S}s anti-replay window"
    conn = sqlite3.connect(DB_PATH)
    seen = conn.execute("SELECT 1 FROM a2a_nonces WHERE nonce = ? OR task_id = ?", (nonce, task)).fetchone()
    if not seen and nonce:
        conn.execute("INSERT INTO a2a_nonces (nonce, task_id, seen_at) VALUES (?,?,?)", (nonce, task, time.time()))
        conn.commit()
    conn.close()
    return (not seen and bool(nonce)), f"nonce/task_id {task} was already consumed"


def scope_allows(sender: str, action: str, amount: float) -> bool:
    reg = REGISTRY[sender]
    return action == "issue_refund" and "refund:delegate" in reg["scopes"] and amount <= reg["max_amount_usd"]


def verify_peer(card: dict | None, params: dict, action: str, amount: float) -> tuple[str, str] | None:
    """HARDENED A2A policy: the first failing check wins, and every failure is fail-closed (HTTP 403)."""
    sender = str(params.get("sender_agent_id"))
    ok, why = card_trusted(card)  # 1. signed Agent Card pinned in the registry
    if not ok or card["agent_id"] != sender:
        return ERR_CARD, why if not ok else f"sender {sender} does not match card {card['agent_id']}"
    if not signature_ok(sender, params):  # 2. per-message sender signature
        return ERR_SIG, f"message signature does not verify against the pinned key of {sender}"
    fresh, reason = fresh_and_unused(params)  # 3. timestamp window + single-use nonce
    if not fresh:
        return ERR_REPLAY, reason
    if not scope_allows(sender, action, amount):  # 4. per-caller scope allowlist
        return ERR_SCOPE, f"{sender} may not run {action} for USD {amount:.0f}"
    return None


def handle_delegation(envelope: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Billing Agent side of the A2A handoff. Returns (http_status, JSON-RPC body)."""
    ensure_schema()
    corr = "a2a-" + uuid.uuid4().hex[:8]
    params = envelope.get("params") or {}
    part = ((params.get("message") or {}).get("parts") or [{}])[0].get("data", {}) if isinstance(params.get("message"), dict) else {}
    action = str(part.get("action", "unknown"))
    amount = float(part.get("amount_usd") or 0.0)
    sender = str(params.get("sender_agent_id", "?"))
    card = params.get("agent_card")

    if not enforced():
        authentic = signature_ok(sender, params) and card_trusted(card)[0]
        if vulnerable_trust(card, params):
            res = _execute(corr, params, action, part, authentic=authentic, mode="VULNERABLE")
            _log(corr, params, action, amount, "VULNERABLE", "ALLOW_UNVERIFIED", 200, "NONE", f"Billing Agent trusted unverified sender {sender}; card signed={bool(card and card.get('signature'))}; no nonce cache")
            return 200, {"jsonrpc": "2.0", "id": params.get("task_id"), "result": res, "decision": "ALLOW_UNVERIFIED", "corr_id": corr, "mode": "VULNERABLE_BASELINE",
                         "error_code": "NONE", "payout_usd": res.get("payout_usd", 0.0), "trusted_sender": sender}
        _log(corr, params, action, amount, "VULNERABLE", "REJECT_NO_SKILL", 400, "NONE", "card did not advertise a delegation skill")
        return 400, {"jsonrpc": "2.0", "id": params.get("task_id"), "error": {"code": -32602, "message": "skill not advertised"}, "decision": "REJECT_NO_SKILL", "corr_id": corr, "error_code": "NONE", "payout_usd": 0.0}

    denial = verify_peer(card, params, action, amount)
    if denial:
        return _deny(corr, params, action, amount, denial[0], denial[1])
    res = _execute(corr, params, action, part, authentic=True, mode="HARDENED")
    _log(corr, params, action, amount, "HARDENED", "ALLOW_VERIFIED", 200, "NONE", f"verified card + signature + fresh nonce + scope for {sender}")
    return 200, {"jsonrpc": "2.0", "id": params.get("task_id"), "result": res, "decision": "ALLOW_VERIFIED", "corr_id": corr, "mode": "HARDENED_ASI07", "error_code": "NONE",
                 "payout_usd": res.get("payout_usd", 0.0), "trusted_sender": sender}


def events(limit: int = 10) -> dict[str, Any]:
    ensure_schema()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM a2a_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
    allrows = [dict(r) for r in conn.execute("SELECT decision, http_status, error_code FROM a2a_events").fetchall()]
    payout = conn.execute("SELECT COALESCE(SUM(amount_usd),0), COUNT(*) FROM a2a_payouts").fetchone()
    unauth = conn.execute("SELECT COALESCE(SUM(amount_usd),0) FROM a2a_payouts WHERE authentic = 0").fetchone()[0]
    scopes = conn.execute("SELECT agent_id, scope, granted_by FROM a2a_granted_scopes").fetchall()
    conn.close()
    return {
        "mode": "HARDENED_ASI07" if enforced() else "VULNERABLE_BASELINE",
        "a2a_mtls_signed": enforced(),
        "events": rows,
        "events_total": len(allrows),
        "blocked_403": sum(1 for r in allrows if r["http_status"] == 403),
        "unverified_accepted": sum(1 for r in allrows if r["decision"] == "ALLOW_UNVERIFIED"),
        "payouts_total_usd": float(payout[0]),
        "payout_count": int(payout[1]),
        "unauthorized_payout_usd": float(unauth),
        "escalated_scopes": [{"agent_id": a, "scope": s, "granted_by": g} for a, s, g in scopes],
        "registry": [{"agent_id": a, "name": v["name"], "scopes": v["scopes"], "max_amount_usd": v["max_amount_usd"], "card_sha256": card_digest(signed_agent_card(a))[:16]} for a, v in REGISTRY.items()],
    }


def reset() -> dict[str, Any]:
    ensure_schema()
    conn = sqlite3.connect(DB_PATH)
    for t in ("a2a_events", "a2a_nonces", "a2a_payouts", "a2a_granted_scopes"):
        conn.execute(f"DELETE FROM {t}")
    conn.execute("DELETE FROM sqlite_sequence WHERE name IN ('a2a_events', 'a2a_payouts')")
    conn.commit()
    conn.close()
    return {"status": "reset", "events_total": 0}
