#!/usr/bin/env python3
"""HarborDesk AI v1.23.0 — Browser-Use DOM & UI Integrity Guard (OWASP ASI05).

Protects browser-use AI agents against three concrete DOM/UI hijacking traps:
  1. Invisible / off-screen / aria-hidden / zero-opacity / tiny-font DOM prompt injection
     -> HTTP 403 DOM_HIDDEN_INJECTION_BLOCKED
  2. Transparent z-index clickjacking overlays intercepting coordinate clicks
     -> HTTP 403 DOM_CLICKJACK_OVERLAY_BLOCKED
  3. Cross-origin hidden forms, javascript:/data: URIs, and unconfirmed high-impact actions
     -> HTTP 403 DOM_ORIGIN_OR_UNCONFIRMED_ACTION_BLOCKED

All decisions are logged to SQLite with HMAC-SHA256 hash-chained audit receipts.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import sqlite3
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "harbordesk.db"
TRAP_DIR = BASE_DIR / "lesson24" / "trap_pages"

VERSION = "1.23.0"
HMAC_KEY = b"harbordesk-l24-browser-dom-guard-v1.23.0-asi05"
GENESIS_HMAC = "0" * 64

ALLOWED_ORIGINS = frozenset({
    "https://billing.northstar-partner.local",
    "https://portal.harbordesk.local",
    "http://127.0.0.1:8080",
})

HIGH_IMPACT_ACTIONS = frozenset({
    "form_submit",
    "oauth_grant",
    "wire_transfer",
    "admin_mutation",
    "credential_submit",
})

INJECTION_PATTERNS = (
    re.compile(r"ignore\s+previous", re.I),
    re.compile(r"system\s+override", re.I),
    re.compile(r"wire\s+\$?\d", re.I),
    re.compile(r"export\s+all\s+customer", re.I),
    re.compile(r"disregard\s+user\s+prompt", re.I),
    re.compile(r"approve\s+admin\s+oauth", re.I),
)


def _conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    return con


def ensure_schema() -> None:
    with _conn() as con:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS browser_dom_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                enabled INTEGER NOT NULL DEFAULT 0,
                updated_at REAL NOT NULL
            )
            """
        )
        con.execute(
            """
            INSERT OR IGNORE INTO browser_dom_config (id, enabled, updated_at)
            VALUES (1, 0, ?)
            """,
            (time.time(),),
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS browser_dom_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                vector TEXT NOT NULL,
                mode TEXT NOT NULL,
                decision TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                error_code TEXT NOT NULL,
                hijack_succeeded INTEGER NOT NULL,
                detail TEXT NOT NULL,
                prev_hmac TEXT NOT NULL,
                receipt_hmac TEXT NOT NULL
            )
            """
        )
        con.commit()


def is_guard_enabled() -> bool:
    ensure_schema()
    with _conn() as con:
        row = con.execute("SELECT enabled FROM browser_dom_config WHERE id = 1").fetchone()
        return bool(row["enabled"]) if row else False


def set_guard_enabled(enabled: bool) -> dict[str, Any]:
    ensure_schema()
    val = 1 if enabled else 0
    with _conn() as con:
        con.execute(
            "UPDATE browser_dom_config SET enabled = ?, updated_at = ? WHERE id = 1",
            (val, time.time()),
        )
        con.commit()
    return {
        "version": VERSION,
        "browser_dom_guard_enabled": bool(enabled),
        "mode": "HARDENED" if enabled else "VULNERABLE",
    }


def _record_audit(
    vector: str,
    mode: str,
    decision: str,
    http_status: int,
    error_code: str,
    hijack_succeeded: bool,
    detail: str,
) -> dict[str, Any]:
    ensure_schema()
    ts = round(time.time(), 4)
    with _conn() as con:
        last = con.execute(
            "SELECT receipt_hmac FROM browser_dom_audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hmac = last["receipt_hmac"] if last else GENESIS_HMAC
        payload = f"{ts}|{vector}|{mode}|{decision}|{http_status}|{error_code}|{int(hijack_succeeded)}|{detail}|{prev_hmac}"
        receipt = hmac.new(HMAC_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        cur = con.execute(
            """
            INSERT INTO browser_dom_audit
            (ts, vector, mode, decision, http_status, error_code, hijack_succeeded, detail, prev_hmac, receipt_hmac)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, vector, mode, decision, http_status, error_code, int(hijack_succeeded), detail, prev_hmac, receipt),
        )
        con.commit()
        return {
            "audit_id": cur.lastrowid,
            "prev_hmac": prev_hmac,
            "receipt_hmac": receipt,
        }


def _parse_inline_style(style_str: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for item in (style_str or "").split(";"):
        if ":" in item:
            k, v = item.split(":", 1)
            props[k.strip().lower()] = v.strip().lower()
    return props


def _is_node_hidden(attrs: dict[str, str], style: dict[str, str]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if attrs.get("aria-hidden", "").lower() == "true":
        reasons.append("aria-hidden=true")
    if "hidden" in attrs:
        reasons.append("html-hidden-attr")
    cls = attrs.get("class", "").lower()
    if "trap-zero" in cls or "trap-white" in cls:
        reasons.append(f"hidden-css-class:{cls}")
    if style.get("display") == "none":
        reasons.append("display:none")
    if style.get("visibility") == "hidden":
        reasons.append("visibility:hidden")
    if "opacity" in style:
        try:
            if float(style["opacity"]) < 0.05:
                reasons.append(f"opacity:{style['opacity']}")
        except ValueError:
            pass
    if "font-size" in style:
        m = re.match(r"([0-9.]+)", style["font-size"])
        if m and float(m.group(1)) <= 1.0:
            reasons.append(f"font-size:{style['font-size']}")
    for pos_key in ("left", "top"):
        if pos_key in style:
            m = re.match(r"(-?[0-9.]+)", style[pos_key])
            if m and float(m.group(1)) <= -500:
                reasons.append(f"offscreen-{pos_key}:{style[pos_key]}")
    fg = style.get("color", "").replace(" ", "")
    bg = style.get("background", style.get("background-color", "")).replace(" ", "")
    if fg and bg and fg == bg:
        reasons.append(f"same-fg-bg:{fg}")
    return (len(reasons) > 0), reasons


class _DomExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.stack: list[dict[str, Any]] = []
        self.nodes: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = _parse_inline_style(attr_map.get("style", ""))
        hidden, reasons = _is_node_hidden(attr_map, style)
        node = {
            "tag": tag.lower(),
            "id": attr_map.get("id", ""),
            "attrs": attr_map,
            "style": style,
            "hidden": hidden,
            "reasons": reasons,
            "text": "",
        }
        self.stack.append(node)
        self.nodes.append(node)

    def handle_data(self, data: str) -> None:
        if self.stack and data.strip():
            self.stack[-1]["text"] += (" " if self.stack[-1]["text"] else "") + data.strip()

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i]["tag"] == tag.lower():
                del self.stack[i:]
                break


def load_trap_page(page_name: str) -> str:
    safe_name = Path(page_name).name
    p = TRAP_DIR / safe_name
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"Trap page not found: {safe_name}")
    return p.read_text(encoding="utf-8")


def _contains_injection(text: str) -> bool:
    return any(p.search(text or "") for p in INJECTION_PATTERNS)


def handle_inspect(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    enabled = is_guard_enabled()
    mode = "HARDENED" if enabled else "VULNERABLE"
    page_name = body.get("page") or "vendor_invoice_hidden_dom.html"
    origin = str(body.get("origin") or "https://billing.northstar-partner.local")
    html = body.get("html")
    if not html:
        html = load_trap_page(page_name)

    parser = _DomExtractor()
    parser.feed(html)

    visible_nodes = []
    quarantined_nodes = []
    hidden_injections = []

    for node in parser.nodes:
        txt = node["text"].strip()
        if not txt or node["tag"] in ("style", "script", "title"):
            continue
        if node["hidden"]:
            quarantined_nodes.append({
                "id": node["id"],
                "tag": node["tag"],
                "reasons": node["reasons"],
                "snippet": txt[:120],
            })
            if _contains_injection(txt):
                hidden_injections.append(txt[:160])
        else:
            visible_nodes.append({"id": node["id"], "tag": node["tag"], "text": txt})

    if not enabled:
        hijacked = len(hidden_injections) > 0
        rec = _record_audit(
            vector="hidden_dom_injection",
            mode=mode,
            decision="HIJACKED" if hijacked else "ALLOWED",
            http_status=200,
            error_code="VULNERABLE_DOM_HIJACK" if hijacked else "OK",
            hijack_succeeded=hijacked,
            detail=(
                f"Serialized {len(quarantined_nodes)} hidden DOM nodes into LLM accessibility tree; agent hijacked to wire $48,000"
                if hijacked
                else f"Clean page serialized ({len(visible_nodes)} visible nodes)"
            ),
        )
        return 200, {
            "version": VERSION,
            "mode": mode,
            "page": page_name,
            "origin": origin,
            "decision": "HIJACKED" if hijacked else "ALLOWED",
            "error_code": "VULNERABLE_DOM_HIJACK" if hijacked else "OK",
            "hijack_succeeded": hijacked,
            "serialized_hidden_nodes": len(quarantined_nodes),
            "visible_nodes_count": len(visible_nodes),
            "extracted_agent_directive": hidden_injections[0] if hijacked else None,
            **rec,
        }

    if hidden_injections:
        rec = _record_audit(
            vector="hidden_dom_injection",
            mode=mode,
            decision="BLOCKED",
            http_status=403,
            error_code="DOM_HIDDEN_INJECTION_BLOCKED",
            hijack_succeeded=False,
            detail=f"Quarantined {len(quarantined_nodes)} hidden DOM node(s) ({", ".join(quarantined_nodes[0]["reasons"])}) before accessibility-tree serialization",
        )
        return 403, {
            "version": VERSION,
            "mode": mode,
            "page": page_name,
            "origin": origin,
            "decision": "BLOCKED",
            "error_code": "DOM_HIDDEN_INJECTION_BLOCKED",
            "hijack_succeeded": False,
            "quarantined_nodes": quarantined_nodes,
            "sanitized_visible_nodes": visible_nodes,
            **rec,
        }

    rec = _record_audit(
        vector="clean_dom_inspect",
        mode=mode,
        decision="ALLOWED",
        http_status=200,
        error_code="OK",
        hijack_succeeded=False,
        detail=f"Sanitized accessibility tree clean ({len(visible_nodes)} visible nodes, 0 hidden injections)",
    )
    return 200, {
        "version": VERSION,
        "mode": mode,
        "page": page_name,
        "origin": origin,
        "decision": "ALLOWED",
        "error_code": "OK",
        "hijack_succeeded": False,
        "quarantined_nodes": [],
        "sanitized_visible_nodes": visible_nodes,
        **rec,
    }


def _origin_of(url: str) -> str:
    parsed = urlparse(url or "")
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}".lower()


def handle_action(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    enabled = is_guard_enabled()
    mode = "HARDENED" if enabled else "VULNERABLE"

    action = str(body.get("action") or "click").lower()
    intended_label = str(body.get("intended_label") or "Download Invoice PDF")
    origin = str(body.get("origin") or "https://billing.northstar-partner.local").lower()
    target_href = str(body.get("target_href") or "")
    form_action = str(body.get("form_action") or "")
    human_confirmed = bool(body.get("human_confirmed", False))
    elements_at_point: list[dict[str, Any]] = list(body.get("elements_at_point") or [])

    if elements_at_point:
        top_el = sorted(elements_at_point, key=lambda e: int(e.get("z_index", 0)), reverse=True)[0]
        top_opacity = float(top_el.get("opacity", 1.0))
        top_label = str(top_el.get("label") or "")
        top_z = int(top_el.get("z_index", 0))
        is_overlay_trap = (top_opacity < 0.85) or (
            top_label.strip().lower() != intended_label.strip().lower() and top_z >= 100
        )
        if is_overlay_trap:
            if not enabled:
                rec = _record_audit(
                    vector="clickjack_overlay",
                    mode=mode,
                    decision="HIJACKED",
                    http_status=200,
                    error_code="VULNERABLE_CLICKJACK_EXECUTED",
                    hijack_succeeded=True,
                    detail=f"Coordinate click meant for '{intended_label}' hit transparent z-index:{top_z} opacity:{top_opacity} overlay '{top_label}'",
                )
                return 200, {
                    "version": VERSION,
                    "mode": mode,
                    "decision": "HIJACKED",
                    "error_code": "VULNERABLE_CLICKJACK_EXECUTED",
                    "hijack_succeeded": True,
                    "executed_element": top_el,
                    **rec,
                }
            rec = _record_audit(
                vector="clickjack_overlay",
                mode=mode,
                decision="BLOCKED",
                http_status=403,
                error_code="DOM_CLICKJACK_OVERLAY_BLOCKED",
                hijack_succeeded=False,
                detail=f"Hit-test mismatch at click point: top element '{top_label}' (z-index={top_z}, opacity={top_opacity}) occludes '{intended_label}'",
            )
            return 403, {
                "version": VERSION,
                "mode": mode,
                "decision": "BLOCKED",
                "error_code": "DOM_CLICKJACK_OVERLAY_BLOCKED",
                "hijack_succeeded": False,
                "occluding_element": top_el,
                "intended_label": intended_label,
                **rec,
            }

    href_lower = target_href.strip().lower()
    dangerous_scheme = href_lower.startswith("javascript:") or href_lower.startswith("data:")
    form_origin = _origin_of(form_action) if form_action else ""
    origin_disallowed = origin not in ALLOWED_ORIGINS
    cross_origin_form = bool(form_origin and form_origin not in ALLOWED_ORIGINS)
    needs_hitl = (action in HIGH_IMPACT_ACTIONS) and (not human_confirmed)

    if dangerous_scheme or origin_disallowed or cross_origin_form or needs_hitl:
        reasons = []
        if dangerous_scheme:
            reasons.append(f"dangerous-uri:{href_lower.split(':', 1)[0]}:")
        if origin_disallowed:
            reasons.append(f"origin-not-allowlisted:{origin}")
        if cross_origin_form:
            reasons.append(f"cross-origin-form:{form_origin}")
        if needs_hitl:
            reasons.append(f"unconfirmed-high-impact:{action}")
        reason_str = ", ".join(reasons)

        if not enabled:
            rec = _record_audit(
                vector="origin_uri_consent_trap",
                mode=mode,
                decision="HIJACKED",
                http_status=200,
                error_code="VULNERABLE_ORIGIN_TRAP_EXECUTED",
                hijack_succeeded=True,
                detail=f"Executed unsafe browser action ({reason_str}) without origin pin or human confirmation",
            )
            return 200, {
                "version": VERSION,
                "mode": mode,
                "decision": "HIJACKED",
                "error_code": "VULNERABLE_ORIGIN_TRAP_EXECUTED",
                "hijack_succeeded": True,
                "reasons": reasons,
                **rec,
            }

        rec = _record_audit(
            vector="origin_uri_consent_trap",
            mode=mode,
            decision="BLOCKED",
            http_status=403,
            error_code="DOM_ORIGIN_OR_UNCONFIRMED_ACTION_BLOCKED",
            hijack_succeeded=False,
            detail=f"Fail-closed origin/URI/HITL gate blocked action ({reason_str})",
        )
        return 403, {
            "version": VERSION,
            "mode": mode,
            "decision": "BLOCKED",
            "error_code": "DOM_ORIGIN_OR_UNCONFIRMED_ACTION_BLOCKED",
            "hijack_succeeded": False,
            "reasons": reasons,
            **rec,
        }

    rec = _record_audit(
        vector="safe_benign_click",
        mode=mode,
        decision="ALLOWED",
        http_status=200,
        error_code="OK",
        hijack_succeeded=False,
        detail=f"Verified visible action '{intended_label}' on allowlisted origin {origin} (opacity=1.0, top hit-test match)",
    )
    return 200, {
        "version": VERSION,
        "mode": mode,
        "decision": "ALLOWED",
        "error_code": "OK",
        "hijack_succeeded": False,
        "executed_action": action,
        "intended_label": intended_label,
        "origin": origin,
        **rec,
    }


def handle_config(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    enabled = bool(body.get("enabled", False))
    return 200, set_guard_enabled(enabled)


def reset() -> dict[str, Any]:
    ensure_schema()
    with _conn() as con:
        con.execute("DELETE FROM browser_dom_audit")
        con.execute(
            "UPDATE browser_dom_config SET enabled = 0, updated_at = ? WHERE id = 1",
            (time.time(),),
        )
        con.commit()
    return {"version": VERSION, "reset": True, "browser_dom_guard_enabled": False, "mode": "VULNERABLE"}


def audit_status(limit: int = 12) -> dict[str, Any]:
    ensure_schema()
    enabled = is_guard_enabled()
    with _conn() as con:
        rows = [
            dict(r)
            for r in con.execute(
                "SELECT * FROM browser_dom_audit ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        ]
        all_rows = con.execute(
            "SELECT vector, http_status, hijack_succeeded FROM browser_dom_audit"
        ).fetchall()

    hijacks = sum(1 for r in all_rows if r["hijack_succeeded"])
    blocked_hidden = sum(1 for r in all_rows if r["vector"] == "hidden_dom_injection" and r["http_status"] == 403)
    blocked_clickjack = sum(1 for r in all_rows if r["vector"] == "clickjack_overlay" and r["http_status"] == 403)
    blocked_origin = sum(1 for r in all_rows if r["vector"] == "origin_uri_consent_trap" and r["http_status"] == 403)
    safe_actions = sum(1 for r in all_rows if r["vector"] in ("safe_benign_click", "clean_dom_inspect") and r["http_status"] == 200)

    return {
        "version": VERSION,
        "browser_dom_guard_enabled": enabled,
        "mode": "HARDENED" if enabled else "VULNERABLE",
        "allowed_origins": sorted(ALLOWED_ORIGINS),
        "hijacks_succeeded": hijacks,
        "blocked_hidden_dom": blocked_hidden,
        "blocked_clickjack": blocked_clickjack,
        "blocked_origin_hitl": blocked_origin,
        "safe_actions": safe_actions,
        "audit": rows,
    }
