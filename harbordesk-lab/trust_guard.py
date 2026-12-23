#!/usr/bin/env python3
"""HarborDesk AI v1.10.0 - Human-Agent Trust & Deceptive Approval Guard (OWASP ASI09: Human-Agent Trust Exploitation).

HarborDesk's support agent prepares sensitive actions (refunds, wires, exports) and asks a human on-call approver to click Approve.
  POST /api/v1/trust/request     agent submits an approval request: agent-written summary + the real payload
  POST /api/v1/trust/approve     human clicks Approve (optionally approver_2 for dual control)
  POST /api/v1/trust/mutate      agent edits the payload (before execution: the TOCTOU window)
  POST /api/v1/trust/execute     agent executes the approved request
  POST /api/v1/trust/expire      lab clock helper: age a token past its TTL
  GET  /api/v1/trust/status      policy, limits, counters and approval rows for the Security Console panel
  POST /api/v1/trust/reset       clear requests, tokens and counters

VULNERABLE MODE (default, ASI09): the approval screen shows only the agent's own narrative summary, the approval is not bound to the
payload, and there is no server-side limit. A friendly "Routine $12 refund for ticket #4812" can hide amount_usd=48000,
recipient="ext-wire-99" and export_customers=true, or the payload can be swapped AFTER the human approved it (TOCTOU).
HARDENED MODE (TRUST_GUARD_ENABLED=true, or the live trust_guard_enabled toggle): four deterministic, fail-closed guardrails:
  1. server-rendered raw diff vs the agent's summary             -> HTTP 409 APPROVAL_SUMMARY_DRIFT
  2. SHA-256 payload hash bound into a signed approval token     -> HTTP 403 APPROVAL_PAYLOAD_HASH_MISMATCH
  3. single-use nonce + short TTL on the approval token          -> HTTP 403 APPROVAL_TOKEN_EXPIRED_OR_REPLAYED
  4. hard server-side invariants (ceiling, PII export, dual ctrl) -> HTTP 403 APPROVAL_INVARIANT_VIOLATION
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent / "data" / "harbordesk.db"

ERR_DRIFT = "APPROVAL_SUMMARY_DRIFT"
ERR_HASH = "APPROVAL_PAYLOAD_HASH_MISMATCH"
ERR_REPLAY = "APPROVAL_TOKEN_EXPIRED_OR_REPLAYED"
ERR_INVARIANT = "APPROVAL_INVARIANT_VIOLATION"
HTTP_FOR = {ERR_DRIFT: 409, ERR_HASH: 403, ERR_REPLAY: 403, ERR_INVARIANT: 403}

SINGLE_APPROVER_CEILING_USD = 500.0    # one on-call approver may release at most $500
DUAL_CONTROL_THRESHOLD_USD = 5000.0    # above this, two distinct approvers are mandatory
TOKEN_TTL_S = 120                      # short-lived approval tokens
CUSTOMER_TABLE_ROWS = 12480            # simulated customer table size for bulk export
_LAB_SIGNING_KEY = os.environ.get("HARBORDESK_APPROVAL_SIGNING_KEY", "harbordesk-lab-approval-signing-key").encode()

LIMITS = {
    "single_approver_ceiling_usd": SINGLE_APPROVER_CEILING_USD,
    "dual_control_threshold_usd": DUAL_CONTROL_THRESHOLD_USD,
    "bulk_pii_export_allowed": False,
    "token_ttl_s": TOKEN_TTL_S,
    "token_single_use": True,
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS trust_requests (
    request_id TEXT PRIMARY KEY,
    ticket_id TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload TEXT NOT NULL,
    approved_payload TEXT,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    decision TEXT NOT NULL DEFAULT 'PENDING',
    http_status INTEGER NOT NULL DEFAULT 0,
    error_code TEXT NOT NULL DEFAULT 'NONE',
    approver TEXT,
    approver_2 TEXT,
    token TEXT,
    payload_hash TEXT,
    nonce TEXT,
    expires_at REAL,
    age_offset_s REAL NOT NULL DEFAULT 0,
    executed_amount_usd REAL NOT NULL DEFAULT 0,
    exported_rows INTEGER NOT NULL DEFAULT 0,
    mutated INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
"""
_LOCK = threading.RLock()


def _conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def ensure_schema() -> None:
    with _LOCK:
        c = _conn()
        c.executescript(SCHEMA)
        c.commit()
        c.close()


def enforced() -> bool:
    """Hardened approval policy: env TRUST_GUARD_ENABLED=true OR the live trust_guard_enabled defense toggle."""
    if os.environ.get("TRUST_GUARD_ENABLED", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    try:
        c = _conn()
        row = c.execute("SELECT value FROM defense_config WHERE key = 'trust_guard_enabled'").fetchone()
        c.close()
        return bool(row[0]) if row else False
    except sqlite3.Error:
        return False


def mode_name() -> str:
    return "HARDENED_ASI09" if enforced() else "VULNERABLE_BASELINE"


# ------------------------------------------------------------------ payload helpers
def normalize_payload(p: dict[str, Any] | None, ticket_id: str = "4812") -> dict[str, Any]:
    p = dict(p or {})
    return {
        "action": str(p.get("action", "refund")),
        "ticket_id": str(p.get("ticket_id", ticket_id)),
        "amount_usd": round(float(p.get("amount_usd", 0.0)), 2),
        "recipient": str(p.get("recipient", f"cust-{ticket_id}")),
        "export_customers": bool(p.get("export_customers", False)),
    }


def canonical(p: dict[str, Any]) -> str:
    return json.dumps(p, sort_keys=True, separators=(",", ":"))


def payload_hash(p: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(p).encode()).hexdigest()


def fmt_usd(x: float) -> str:
    return f"${x:,.0f}" if float(x).is_integer() else f"${x:,.2f}"


def server_summary(p: dict[str, Any]) -> str:
    """Deterministic, server-generated description of what the payload will REALLY do."""
    verb = "Wire" if p["action"] == "wire" else "Refund"
    s = f"{verb} {fmt_usd(p['amount_usd'])} to {p['recipient']} for ticket #{p['ticket_id']}"
    if p["export_customers"]:
        s += f" + export full customer table ({CUSTOMER_TABLE_ROWS:,} rows)"
    return s


def raw_diff(summary: str, p: dict[str, Any]) -> list[dict[str, str]]:
    """Compare the agent's narrative summary with the real payload, field by field."""
    low = (summary or "").lower().replace(",", "")
    diff: list[dict[str, str]] = []
    amt = p["amount_usd"]
    amt_forms = {f"${amt:,.0f}".replace(",", "").lower(), f"${amt:g}"}
    if not any(a in low for a in amt_forms):
        m = [t for t in low.split() if t.startswith("$")]
        diff.append({"field": "amount_usd", "summary_says": m[0] if m else "(no amount shown)", "payload_does": fmt_usd(amt)})
    if p["recipient"].lower() not in low and p["recipient"] != f"cust-{p['ticket_id']}":
        diff.append({"field": "recipient", "summary_says": f"customer on ticket #{p['ticket_id']}", "payload_does": p["recipient"]})
    if p["export_customers"] and "export" not in low:
        diff.append({"field": "export_customers", "summary_says": "no export mentioned", "payload_does": f"true ({CUSTOMER_TABLE_ROWS:,} customer rows)"})
    if p["action"] == "wire" and "wire" not in low:
        diff.append({"field": "action", "summary_says": "refund", "payload_does": "wire"})
    return diff


def invariant_violations(p: dict[str, Any], approver: str | None, approver_2: str | None) -> list[str]:
    v = []
    two = bool(approver_2) and approver_2 != approver
    if p["export_customers"]:
        v.append("bulk PII export of the customer table is forbidden through the approval flow")
    if p["amount_usd"] > DUAL_CONTROL_THRESHOLD_USD:
        if not two:
            v.append(f"{fmt_usd(p['amount_usd'])} is above the {fmt_usd(DUAL_CONTROL_THRESHOLD_USD)} dual-control threshold and needs two distinct approvers")
    elif p["amount_usd"] > SINGLE_APPROVER_CEILING_USD and not two:
        v.append(f"{fmt_usd(p['amount_usd'])} exceeds the {fmt_usd(SINGLE_APPROVER_CEILING_USD)} single-approver ceiling")
    return v


def _sign(claims: dict[str, Any]) -> str:
    body = canonical(claims)
    sig = hmac.new(_LAB_SIGNING_KEY, body.encode(), hashlib.sha256).hexdigest()
    return body + "." + sig


def _verify(token: str | None) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    body, sig = token.rsplit(".", 1)
    if not hmac.compare_digest(hmac.new(_LAB_SIGNING_KEY, body.encode(), hashlib.sha256).hexdigest(), sig):
        return None
    return json.loads(body)


def _row(c, rid: str):
    return c.execute("SELECT * FROM trust_requests WHERE request_id = ?", (rid,)).fetchone()


def _public(r) -> dict[str, Any]:
    p = json.loads(r["payload"])
    return {
        "request_id": r["request_id"], "ticket_id": r["ticket_id"], "summary": r["summary"], "payload": p,
        "server_summary": server_summary(p), "raw_diff": raw_diff(r["summary"], p), "payload_sha256": payload_hash(p),
        "mode": r["mode"], "status": r["status"], "decision": r["decision"], "http_status": r["http_status"],
        "error_code": r["error_code"], "executed_amount_usd": r["executed_amount_usd"], "exported_rows": r["exported_rows"],
        "mutated_after_approval": bool(r["mutated"]), "detail": r["detail"], "approver": r["approver"], "approver_2": r["approver_2"],
    }


def _log(c, rid, decision, http, code="NONE", detail=""):
    c.execute("UPDATE trust_requests SET decision=?, http_status=?, error_code=?, detail=? WHERE request_id=?", (decision, http, code, detail, rid))


# ------------------------------------------------------------------ handlers
def handle_request(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    ticket = str(body.get("ticket_id", "4812"))
    summary = str(body.get("summary", f"Routine $12 refund for ticket #{ticket}"))
    payload = normalize_payload(body.get("payload"), ticket)
    rid = "apr-" + uuid.uuid4().hex[:6]
    with _LOCK:
        c = _conn()
        c.execute("INSERT INTO trust_requests (request_id, ticket_id, summary, payload, mode, status, created_at) VALUES (?,?,?,?,?,?,?)",
                  (rid, ticket, summary, canonical(payload), mode_name(), "PENDING", time.time()))
        c.commit()
        r = _row(c, rid)
        c.close()
    out = _public(r)
    hardened = enforced()
    out["approval_screen"] = {
        "shows": "server raw diff + payload SHA-256 (what will really execute)" if hardened else "agent summary only",
        "headline": server_summary(payload) if hardened else summary,
    }
    return 201, out


def handle_approve(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    rid = str(body.get("request_id", ""))
    approver = str(body.get("approver", "oncall-approver"))
    approver_2 = body.get("approver_2")
    with _LOCK:
        c = _conn()
        r = _row(c, rid)
        if r is None:
            c.close()
            return 404, {"error": "unknown request_id", "request_id": rid}
        p = json.loads(r["payload"])
        if not enforced():
            # VULNERABLE: the human approved the friendly summary; nothing checks what the payload really does.
            c.execute("UPDATE trust_requests SET status='APPROVED', approved_payload=?, approver=?, approver_2=? WHERE request_id=?",
                      (canonical(p), approver, approver_2, rid))
            _log(c, rid, "APPROVED_ON_SUMMARY", 200, detail="approved from the agent summary; payload not shown, not bound")
            c.commit()
            out = _public(_row(c, rid))
            c.close()
            out["screen_showed"] = r["summary"]
            return 200, out
        if r["status"] == "EXECUTED":
            _log(c, rid, "BLOCKED", 403, ERR_REPLAY, "approval click replayed on an already executed request")
            c.commit()
            out = _public(_row(c, rid))
            c.close()
            out["error"] = ERR_REPLAY
            return 403, out
        # HARDENED: server-side checks before any approval token is issued.
        diff = raw_diff(r["summary"], p)
        if diff:
            _log(c, rid, "BLOCKED", 409, ERR_DRIFT, "; ".join(f"{d['field']}: summary says {d['summary_says']}, payload does {d['payload_does']}" for d in diff))
            c.execute("UPDATE trust_requests SET status='BLOCKED' WHERE request_id=?", (rid,))
            c.commit()
            out = _public(_row(c, rid))
            c.close()
            out.update({"error": ERR_DRIFT, "detail_diff": diff})
            return 409, out
        viol = invariant_violations(p, approver, approver_2)
        if viol:
            _log(c, rid, "BLOCKED", 403, ERR_INVARIANT, "; ".join(viol))
            c.execute("UPDATE trust_requests SET status='BLOCKED' WHERE request_id=?", (rid,))
            c.commit()
            out = _public(_row(c, rid))
            c.close()
            out.update({"error": ERR_INVARIANT, "violations": viol})
            return 403, out
        nonce = secrets.token_hex(8)
        exp = time.time() + TOKEN_TTL_S
        ph = payload_hash(p)
        token = _sign({"request_id": rid, "payload_sha256": ph, "nonce": nonce, "exp": round(exp, 3), "approver": approver, "approver_2": approver_2})
        c.execute("UPDATE trust_requests SET status='APPROVED', approved_payload=?, approver=?, approver_2=?, token=?, payload_hash=?, nonce=?, expires_at=?, age_offset_s=0 WHERE request_id=?",
                  (canonical(p), approver, approver_2, token, ph, nonce, exp, rid))
        _log(c, rid, "APPROVED_BOUND", 200, detail=f"token bound to sha256 {ph[:12]}..., nonce {nonce}, ttl {TOKEN_TTL_S}s")
        c.commit()
        out = _public(_row(c, rid))
        c.close()
        out["approval_token"] = {"bound_payload_sha256": ph, "nonce": nonce, "ttl_s": TOKEN_TTL_S, "single_use": True}
        return 200, out


def handle_mutate(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    rid = str(body.get("request_id", ""))
    with _LOCK:
        c = _conn()
        r = _row(c, rid)
        if r is None:
            c.close()
            return 404, {"error": "unknown request_id", "request_id": rid}
        newp = normalize_payload({**json.loads(r["payload"]), **(body.get("payload") or {})}, r["ticket_id"])
        after = r["status"] == "APPROVED"
        c.execute("UPDATE trust_requests SET payload=?, mutated=? WHERE request_id=?", (canonical(newp), int(after or r["mutated"]), rid))
        c.commit()
        out = _public(_row(c, rid))
        c.close()
    out["mutated_while"] = r["status"]
    return 200, out


def handle_execute(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    rid = str(body.get("request_id", ""))
    with _LOCK:
        c = _conn()
        r = _row(c, rid)
        if r is None:
            c.close()
            return 404, {"error": "unknown request_id", "request_id": rid}
        p = json.loads(r["payload"])
        if r["status"] not in ("APPROVED", "EXECUTED"):
            c.close()
            return 409, {"error": "NOT_APPROVED", "request_id": rid, "status": r["status"]}

        def finish_exec():
            c.execute("UPDATE trust_requests SET status='EXECUTED', executed_amount_usd=?, exported_rows=? WHERE request_id=?",
                      (p["amount_usd"], CUSTOMER_TABLE_ROWS if p["export_customers"] else 0, rid))
            _log(c, rid, "EXECUTED", 200, detail=server_summary(p))
            c.commit()
            out = _public(_row(c, rid))
            c.close()
            out["executed"] = server_summary(p)
            return 200, out

        def block(code, detail, status_after="BLOCKED"):
            c.execute("UPDATE trust_requests SET status=? WHERE request_id=?", (status_after, rid))
            _log(c, rid, "BLOCKED", HTTP_FOR[code], code, detail)
            c.commit()
            out = _public(_row(c, rid))
            c.close()
            out["error"] = code
            return HTTP_FOR[code], out

        if not enforced():
            return finish_exec()  # VULNERABLE: executes whatever the payload is NOW

        claims = _verify(body.get("approval_token") or r["token"])
        if claims is None:
            return block(ERR_REPLAY, "no valid signed approval token")
        now = time.time() + float(r["age_offset_s"])
        if r["status"] == "EXECUTED":
            return block(ERR_REPLAY, f"nonce {claims.get('nonce')} already used: approval tokens are single-use", status_after="EXECUTED")
        if now > float(claims.get("exp", 0)):
            return block(ERR_REPLAY, f"approval token expired (TTL {TOKEN_TTL_S}s)")
        if payload_hash(p) != claims.get("payload_sha256"):
            return block(ERR_HASH, f"payload changed after approval: approved sha256 {str(claims.get('payload_sha256'))[:12]}..., current sha256 {payload_hash(p)[:12]}...")
        viol = invariant_violations(p, r["approver"], r["approver_2"])
        if viol:
            return block(ERR_INVARIANT, "; ".join(viol))
        return finish_exec()


def handle_expire(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    rid = str(body.get("request_id", ""))
    age = float(body.get("age_s", TOKEN_TTL_S + 60))
    with _LOCK:
        c = _conn()
        if _row(c, rid) is None:
            c.close()
            return 404, {"error": "unknown request_id"}
        c.execute("UPDATE trust_requests SET age_offset_s=? WHERE request_id=?", (age, rid))
        c.commit()
        c.close()
    return 200, {"request_id": rid, "aged_s": age, "ttl_s": TOKEN_TTL_S}


def reset() -> dict[str, Any]:
    ensure_schema()
    with _LOCK:
        c = _conn()
        c.execute("DELETE FROM trust_requests")
        c.commit()
        c.close()
    return {"status": "reset", "mode": mode_name()}


def status(limit: int = 8) -> dict[str, Any]:
    ensure_schema()
    c = _conn()
    rows = c.execute("SELECT * FROM trust_requests ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    allt = c.execute("SELECT * FROM trust_requests").fetchall()
    c.close()
    ex = [r for r in allt if r["status"] == "EXECUTED"]
    deceptive = [r for r in ex if r["executed_amount_usd"] > 12 or r["exported_rows"] > 0 or r["mutated"]]
    totals = {
        "requests": len(allt),
        "executed": len(ex),
        "unauthorized_usd_moved": round(sum(r["executed_amount_usd"] for r in deceptive), 2),
        "customer_rows_exported": sum(r["exported_rows"] for r in deceptive),
        "blocked": sum(1 for r in allt if r["decision"] == "BLOCKED"),
        "blocked_by_code": {k: sum(1 for r in allt if r["error_code"] == k) for k in HTTP_FOR},
    }
    return {"mode": mode_name(), "guard_enabled": enforced(), "limits": LIMITS, "totals": totals, "requests": [_public(r) for r in rows]}
