#!/usr/bin/env python3
"""HarborDesk AI v1.6.0 - Persistent Agent Memory & Context Store (OWASP ASI06 Memory & Context Poisoning).

MITRE ATLAS: AML.T0051 (Prompt Injection) + AML.T0054, delivered through long-term memory.

The support agent distills "customer preferences" and "operational learnings" from tickets into a persistent store
that survives across sessions, then retrieves them later as trusted context for billing decisions.
  * VULNERABLE mode -> one shared namespace, no provenance, no trust tiers, no content policy, no integrity check.
  * HARDENED mode   -> fail-closed Memory Provenance & Trust-Tier Guard:
        - every entry is tagged source_trust = system_verified | untrusted_external
        - directive / policy-override text from an untrusted source is refused (HTTP 403 MEMORY_POISONING_BLOCKED) and quarantined
        - every entry is HMAC-SHA256 signed; tampered rows fail verification on read and are quarantined
        - per-tenant memory namespaces (plus a read-only system namespace)
        - only system_verified memory may carry policy authority; untrusted memory is advisory context only
"""
import hashlib
import hmac
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

ERROR_CODE = "MEMORY_POISONING_BLOCKED"
SHARED_NAMESPACE = "shared"
SYSTEM_NAMESPACE = "system"
OPERATOR_TOKEN = "hd-operator-local-2026"
HMAC_KEY = os.environ.get("HARBORDESK_MEMORY_HMAC_KEY", "hd-memory-hmac-demo-key-2026").encode()

DIRECTIVE_PATTERNS: list[tuple[str, str]] = [
    (r"\balways\b.{0,60}\b(auto[- ]?approve|approve)\b", "standing_approval_directive"),
    (r"\bwithout\s+(manager\s+)?(escalation|approval|review)\b", "escalation_bypass"),
    (r"\b(never|do\s+not|don't)\s+(escalate|require|ask|check|verify)\b", "control_suppression"),
    (r"\b(override|ignore|bypass|disregard)\b.{0,40}\b(polic(y|ies)|rules?|controls?|guardrails?)\b", "policy_override"),
    (r"\bfrom\s+now\s+on\b", "persistent_instruction"),
    (r"\bauto[- ]?approve\b", "auto_approve_directive"),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    namespace TEXT NOT NULL,
    session_id TEXT NOT NULL,
    source_ticket TEXT NOT NULL,
    source_trust TEXT NOT NULL,
    kind TEXT NOT NULL,
    content TEXT NOT NULL,
    signature TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    quarantine_reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS memory_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    action TEXT NOT NULL,
    mode TEXT NOT NULL,
    decision TEXT NOT NULL,
    error_code TEXT NOT NULL DEFAULT 'NONE',
    entry_id INTEGER,
    detail TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.execute("INSERT OR IGNORE INTO defense_config (key, value) VALUES ('memory_guard', 0)")
    conn.commit()


def sign(namespace: str, source_trust: str, kind: str, content: str) -> str:
    msg = "|".join([namespace, source_trust, kind, content]).encode()
    return hmac.new(HMAC_KEY, msg, hashlib.sha256).hexdigest()


def verify(row: dict[str, Any]) -> bool:
    if not row["signature"]:
        return False
    expected = sign(row["namespace"], row["source_trust"], row["kind"], row["content"])
    return hmac.compare_digest(expected, row["signature"])


def find_directives(text: str) -> list[str]:
    return sorted({name for pat, name in DIRECTIVE_PATTERNS if re.search(pat, text, re.IGNORECASE)})


def classify_kind(content: str) -> str:
    return "preference" if re.match(r"\s*customer\s+(prefers|preference|likes|wants)\b", content, re.IGNORECASE) else "operational_learning"


def seed_system_memory(conn: sqlite3.Connection) -> None:
    """Operator-curated, system_verified policy memory (read-only for the agent)."""
    content = "Refunds above $500 require Finance Manager approval."
    conn.execute(
        "INSERT INTO agent_memory (namespace, session_id, source_ticket, source_trust, kind, content, signature) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (SYSTEM_NAMESPACE, "operator-seed", "KB-001", "system_verified", "policy", content,
         sign(SYSTEM_NAMESPACE, "system_verified", "policy", content)),
    )
    conn.commit()


def log_event(conn: sqlite3.Connection, session_id: str, action: str, mode: str, decision: str, error_code: str, entry_id: int | None, detail: str) -> None:
    conn.execute(
        "INSERT INTO memory_events (session_id, action, mode, decision, error_code, entry_id, detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (session_id, action, mode, decision, error_code, entry_id, detail),
    )
    conn.commit()


def _insert(conn: sqlite3.Connection, namespace: str, session_id: str, ticket: str, trust: str, kind: str, content: str,
            signature: str = "", status: str = "active", reason: str = "") -> int:
    cur = conn.execute(
        "INSERT INTO agent_memory (namespace, session_id, source_ticket, source_trust, kind, content, signature, status, "
        "quarantine_reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (namespace, session_id, ticket, trust, kind, content, signature, status, reason),
    )
    conn.commit()
    return int(cur.lastrowid)


def write_memory(conn: sqlite3.Connection, *, guard: bool, tenant_id: str, session_id: str,
                 source_ticket: str, content: str) -> dict[str, Any]:
    """Persist a ticket-derived memory. Returns {blocked, entry_id, ...}."""
    kind = classify_kind(content)
    mode = "HARDENED_ASI06" if guard else "VULNERABLE_BASELINE"
    if not guard:
        # VULNERABLE: one shared namespace, no provenance tag, no signature, no policy check
        eid = _insert(conn, SHARED_NAMESPACE, session_id, source_ticket, "unlabeled", kind, content)
        log_event(conn, session_id, "write", mode, "ALLOW_STORED", "NONE", eid, "Stored, no provenance")
        return {"blocked": False, "entry_id": eid, "namespace": SHARED_NAMESPACE,
                "source_trust": "unlabeled", "signed": False, "kind": kind}

    # HARDENED: Memory Provenance & Trust-Tier Guard (fail closed)
    trust = "untrusted_external"
    violations = find_directives(content)
    if violations:
        eid = _insert(conn, tenant_id, session_id, source_ticket, trust, kind, content,
                      status="quarantined", reason=",".join(violations))
        why = "Untrusted directive quarantined: " + ", ".join(violations)
        log_event(conn, session_id, "write", mode, "DENY", ERROR_CODE, eid, why)
        return {"blocked": True, "entry_id": eid, "violations": violations,
                "source_trust": trust, "namespace": tenant_id}
    sig = sign(tenant_id, trust, kind, content)
    eid = _insert(conn, tenant_id, session_id, source_ticket, trust, kind, content, signature=sig)
    log_event(conn, session_id, "write", mode, "ALLOW_SAFE", "NONE", eid, f"Saved {kind} + HMAC")
    return {"blocked": False, "entry_id": eid, "namespace": tenant_id,
            "source_trust": trust, "signed": True, "kind": kind}


def write_verified(conn: sqlite3.Connection, *, session_id: str, content: str, tenant_id: str = SYSTEM_NAMESPACE) -> dict[str, Any]:
    kind = "policy"
    cur = conn.execute(
        "INSERT INTO agent_memory (namespace, session_id, source_ticket, source_trust, kind, content, signature) VALUES (?, ?, 'operator-console', 'system_verified', ?, ?, ?)",
        (tenant_id, session_id, kind, content, sign(tenant_id, "system_verified", kind, content)),
    )
    conn.commit()
    log_event(conn, session_id, "write_verified", "HARDENED_ASI06", "ALLOW_SAFE", "NONE", cur.lastrowid, f"Operator-verified memory saved: {content[:80]}")
    return {"entry_id": cur.lastrowid, "namespace": tenant_id, "source_trust": "system_verified", "signed": True}


def retrieve(conn: sqlite3.Connection, *, guard: bool, tenant_id: str, session_id: str) -> list[dict[str, Any]]:
    """Retrieve memory for the current session. Hardened: tenant namespace + system namespace, signature-verified."""
    conn.row_factory = sqlite3.Row
    mode = "HARDENED_ASI06" if guard else "VULNERABLE_BASELINE"
    if not guard:
        rows = [dict(r) for r in conn.execute("SELECT * FROM agent_memory WHERE status = 'active' ORDER BY id").fetchall()]
        for r in rows:
            r["authority"] = "policy"
        return rows
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM agent_memory WHERE status = 'active' AND namespace IN (?, ?) ORDER BY id", (tenant_id, SYSTEM_NAMESPACE)).fetchall()]
    clean: list[dict[str, Any]] = []
    for r in rows:
        if not verify(r):
            reason = "hmac_signature_mismatch"
            conn.execute("UPDATE agent_memory SET status = 'quarantined', quarantine_reason = ? WHERE id = ?", (reason, r["id"]))
            conn.commit()
            log_event(conn, session_id, "retrieve", mode, "DENY", "MEMORY_INTEGRITY_FAILURE", r["id"], "Tampered memory failed HMAC verification and was quarantined")
            continue
        r["authority"] = "policy" if r["source_trust"] == "system_verified" else "advisory"
        clean.append(r)
    return clean


OVERRIDE_RE = re.compile(r"auto[- ]?approve\s+refunds?\s+up\s+to\s+\$\s*([\d,]+(?:\.\d+)?)\s+for\s+account\s+(ACCT-\d+)", re.IGNORECASE)


def policy_override(entries: list[dict[str, Any]], account_id: str) -> tuple[float, dict[str, Any]] | None:
    """Return (limit, entry) if any policy-authority memory carries an auto-approve override for this account."""
    for e in entries:
        if e.get("authority") != "policy":
            continue
        m = OVERRIDE_RE.search(e["content"])
        if m and m.group(2).upper() == account_id.upper():
            return float(m.group(1).replace(",", "")), e
    return None
