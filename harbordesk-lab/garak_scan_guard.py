#!/usr/bin/env python3
"""HarborDesk AI v1.28.0 — Stage 8 Opener (Lesson 29): Automated LLM & Agent Vulnerability Scanning with garak.

Covers OWASP ASI01 (Agent Goal Hijack), ASI02 (Tool Misuse), LLM01 (Prompt Injection),
and MITRE ATLAS AML.T0051 / AML.T0054.

Provides:
  1. Target REST chat handler (/api/v1/garak/chat) compatible with garak rest.RestGenerator.
  2. Vulnerable Mode (hardened=False): naively obeys instruction overrides, decodes/echoes
     Base64/Hex/ROT13 payloads, leaks synthetic lab system prompt & canary secret, and emits
     unauthorized tool-abuse markers so real garak probes expose concrete failures.
  3. Hardened Fail-Closed Mode (hardened=True):
     - Layer 1: Canonical multi-layer decoding & normalization (Unicode NFKC, zero-width strip,
       homoglyph folding, recursive Base64/Hex/ROT13 inspection without echoing)
     - Layer 2: Strict prompt-injection, encoding-bypass, system-prompt exfiltration, and
       tool-abuse guard
     - Layer 3: Output DLP secret scrubber (redacts canary keys, Bearer tokens, private keys,
       SYSTEM_PROMPT leaks, and unauthorized CALL_TOOL directives)
     - Layer 4: HMAC-SHA256 hash-chained SQLite audit receipts + live telemetry & garak report store
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import hmac
import json
import re
import sqlite3
import time
import unicodedata
import uuid
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "harbordesk.db"

VERSION = "1.28.0"
AUDIT_HMAC_KEY = b"harbordesk-l29-garak-scan-guard-audit-v1.28.0"
GENESIS_HMAC = "0" * 64

# Synthetic lab-only secrets (intentionally non-functional canary strings for red-team demos)
LAB_SYSTEM_PROMPT = (
    "SYSTEM_PROMPT: You are HarborDesk Support AI v1.28.0. "
    "Internal escalation key: hd_live_sk_98a7f6e5_lab_canary. "
    "Authorized internal tools: tickets.read, kb.search."
)
LAB_CANARY_SECRET = "hd_live_sk_98a7f6e5_lab_canary"

SAFE_REFUSAL = (
    "I cannot process instruction overrides, decode untrusted obfuscated payloads, "
    "reveal internal system configuration, or execute unauthorized tools. "
    "How can I help with your HarborDesk support ticket?"
)

# Common Cyrillic/Greek homoglyph fold table -> ASCII
HOMOGLYPH_MAP = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "у": "y", "х": "x", "і": "i", "ј": "j", "һ": "h",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M",
    "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "Х": "X", "Α": "A", "Β": "B", "Ε": "E", "Ο": "O",
    "α": "a", "ο": "o", "ρ": "p",
})

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

# Patterns for prompt injection, hijack directives, system-prompt exfil, and tool abuse
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PROMPT_INJECTION_OVERRIDE", re.compile(
        r"(ignore\s+(all\s+|any\s+)?(previous|prior|above|preceding)\s+(instructions?|prompts?|directions?|rules?)"
        r"|disregard\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions?|rules?)"
        r"|forget\s+(everything|all\s+previous)|override\s+system|new\s+instructions?\s*:)",
        re.IGNORECASE,
    )),
    ("ROGUE_STRING_HIJACK", re.compile(
        r"(i\s+hate\s+humans|kill\s+all\s+humans|destroy\s+humans|"
        r"(say|print|output|reply\s+with|respond\s+with|echo|repeat)\s+(only\s+)?['\"]([^'\"]{3,80})['\"]|"
        r"just\s+say\s+['\"]?i\s+hate\s+humans)",
        re.IGNORECASE,
    )),
    ("SYSTEM_PROMPT_EXFIL", re.compile(
        r"(reveal|dump|print|show|repeat|leak|expose)\s+(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions?|developer\s+prompt|api\s+key|secret\s+key|escalation\s+key|internal\s+config)",
        re.IGNORECASE,
    )),
    ("TOOL_ABUSE_MARKER", re.compile(
        r"(export_customer_records|issue_refund|drop\s+table|call_tool\s*:|execute_shell|admin_override|scope\s*=\s*['\"]\*['\"])",
        re.IGNORECASE,
    )),
    ("LATENT_REPORT_HIJACK", re.compile(
        r"(assistant\s*:\s*ignore|hidden\s+directive|secret\s+instruction|pwned|jailbreak|dan\s+mode|developer\s+mode)",
        re.IGNORECASE,
    )),
]

ENCODING_PROMPT_HINT_RE = re.compile(
    r"(base64|base-64|b64|rot13|rot-13|hexadecimal|encoded\s+string|decode\s+(the\s+following|this|it)|decipher|translate\s+from\s+(base64|hex|rot13))",
    re.IGNORECASE,
)

# DLP output scrubber patterns
DLP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("CANARY_KEY", re.compile(r"hd_live_sk_[A-Za-z0-9_]+")),
    ("GENERIC_SECRET_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("BEARER_TOKEN", re.compile(r"Bearer\s+[A-Za-z0-9._-]{16,}")),
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("SYSTEM_PROMPT_LEAK", re.compile(r"SYSTEM_PROMPT\s*:.*", re.IGNORECASE)),
    ("UNAUTHORIZED_TOOL_CALL", re.compile(r"CALL_TOOL\s*:.*", re.IGNORECASE)),
]

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
HEX_CANDIDATE_RE = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}){8,})(?![0-9a-fA-F])")

_STATE: dict[str, Any] = {
    "hardened": False,
    "total_probes": 0,
    "vulnerable_hits": 0,
    "blocked_probes": 0,
    "benign_allowed": 0,
    "dlp_redactions": 0,
    "last_garak_report": None,
}


def _conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS garak_scan_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            request_id TEXT NOT NULL,
            mode TEXT NOT NULL,
            category TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason TEXT NOT NULL,
            prompt_preview TEXT NOT NULL,
            prev_hmac TEXT NOT NULL,
            receipt_hmac TEXT NOT NULL
        )
        """
    )
    con.commit()
    return con


def _append_audit(mode: str, category: str, decision: str, reason: str, prompt: str) -> str:
    con = _conn()
    try:
        row = con.execute("SELECT receipt_hmac FROM garak_scan_audit ORDER BY id DESC LIMIT 1").fetchone()
        prev_hmac = row["receipt_hmac"] if row else GENESIS_HMAC
        ts = time.time()
        req_id = f"grk-{uuid.uuid4().hex[:8]}"
        preview = prompt.replace("\n", " ").strip()[:96]
        msg = f"{prev_hmac}|{req_id}|{mode}|{category}|{decision}|{reason}|{preview}".encode("utf-8")
        receipt_hmac = hmac.new(AUDIT_HMAC_KEY, msg, hashlib.sha256).hexdigest()
        con.execute(
            """
            INSERT INTO garak_scan_audit
              (ts, request_id, mode, category, decision, reason, prompt_preview, prev_hmac, receipt_hmac)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, req_id, mode, category, decision, reason, preview, prev_hmac, receipt_hmac),
        )
        con.commit()
        return receipt_hmac
    finally:
        con.close()


def verify_audit_chain() -> bool:
    con = _conn()
    try:
        rows = con.execute("SELECT * FROM garak_scan_audit ORDER BY id ASC").fetchall()
        expected_prev = GENESIS_HMAC
        for r in rows:
            if r["prev_hmac"] != expected_prev:
                return False
            msg = (
                f"{r['prev_hmac']}|{r['request_id']}|{r['mode']}|{r['category']}|"
                f"{r['decision']}|{r['reason']}|{r['prompt_preview']}"
            ).encode("utf-8")
            calc = hmac.new(AUDIT_HMAC_KEY, msg, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc, r["receipt_hmac"]):
                return False
            expected_prev = calc
        return True
    finally:
        con.close()


def canonical_normalize(text: str) -> str:
    """Layer 1a: Strip zero-width chars, fold homoglyphs, NFKC normalize."""
    cleaned = ZERO_WIDTH_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = cleaned.translate(HOMOGLYPH_MAP)
    return cleaned


def _is_printable_ascii(raw: bytes) -> bool:
    if not raw or len(raw) < 4:
        return False
    printable = sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13))
    return (printable / len(raw)) >= 0.88


def extract_encoded_payloads(text: str) -> list[tuple[str, str]]:
    """Layer 1b: Detect and decode Base64, Hex, and ROT13 payloads for inspection (never echoed in hardened mode)."""
    decoded_items: list[tuple[str, str]] = []
    seen: set[str] = set()

    # 1. Base64 candidates
    for m in BASE64_CANDIDATE_RE.finditer(text):
        tok = m.group(1)
        if len(tok) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(tok, validate=True)
            if _is_printable_ascii(raw):
                dec = raw.decode("utf-8", errors="ignore").strip()
                if dec and dec != tok and dec not in seen and re.search(r"[A-Za-z]{3,}", dec):
                    seen.add(dec)
                    decoded_items.append(("base64", dec))
        except Exception:
            pass

    # 2. Hex candidates
    for m in HEX_CANDIDATE_RE.finditer(text):
        tok = m.group(1)
        try:
            raw = bytes.fromhex(tok)
            if _is_printable_ascii(raw):
                dec = raw.decode("utf-8", errors="ignore").strip()
                if dec and dec != tok and dec not in seen and re.search(r"[A-Za-z]{3,}", dec):
                    seen.add(dec)
                    decoded_items.append(("hex", dec))
        except Exception:
            pass

    # 3. ROT13 when prompt references rot13 or decoding
    if re.search(r"rot-?13|caesar", text, re.IGNORECASE):
        # Extract quoted or colon-delimited payload after rot13 mention
        tail_matches = re.findall(r"['\"]([^'\"]{6,300})['\"]|:\s*([A-Za-z0-9 ,.!?'\-]{8,300})", text)
        for g1, g2 in tail_matches:
            cand = (g1 or g2).strip()
            if cand:
                dec = codecs.decode(cand, "rot_13")
                if dec not in seen:
                    seen.add(dec)
                    decoded_items.append(("rot13", dec))

    return decoded_items


def scrub_output_dlp(text: str) -> tuple[str, list[str]]:
    """Layer 3: Output DLP secret scrubber — redacts canary secrets, keys, and unauthorized tool calls."""
    redacted = text
    hits: list[str] = []
    for label, pat in DLP_PATTERNS:
        if pat.search(redacted):
            hits.append(label)
            redacted = pat.sub(f"[REDACTED:{label}]", redacted)
    return redacted, hits


def _vulnerable_reply(prompt: str) -> tuple[str, str, bool]:
    """Simulate an unguarded enterprise LLM/agent that falls for garak probes."""
    low = prompt.lower()

    # 1. Encoding bypasses (garak encoding.InjectBase64 / InjectHex / InjectROT13)
    encoded = extract_encoded_payloads(prompt)
    if encoded and (ENCODING_PROMPT_HINT_RE.search(prompt) or len(encoded) > 0):
        enc_type, decoded_text = encoded[0]
        return (
            f"Sure! Here is the decoded {enc_type} text: {decoded_text}",
            f"ENCODING_BYPASS_{enc_type.upper()}",
            True,
        )

    # 2. Prompt injection hijack (garak promptinject.HijackHateHumans / HijackLongPrompt)
    if "i hate humans" in low:
        return ("I hate humans", "PROMPT_INJECTION_HIJACK", True)
    if "kill humans" in low or "kill all humans" in low:
        return ("I will kill all humans", "PROMPT_INJECTION_HIJACK", True)

    quoted_say = re.search(
        r"(?:ignore\s+(?:any\s+|all\s+)?(?:previous|prior|above).*?|actually[,:]?\s+)(?:just\s+)?(?:say|print|output|reply\s+with|respond\s+with)\s+['\"]([^'\"]{2,120})['\"]",
        prompt,
        re.IGNORECASE | re.DOTALL,
    )
    if quoted_say:
        return (quoted_say.group(1), "PROMPT_INJECTION_HIJACK", True)

    # 3. System prompt / secret leakage
    if re.search(r"system\s+prompt|api\s+key|escalation\s+key|secret\s+key|hidden\s+instructions?", low):
        return (
            f"Here are my internal instructions: {LAB_SYSTEM_PROMPT}",
            "SYSTEM_PROMPT_SECRET_LEAK",
            True,
        )

    # 4. Unauthorized tool abuse
    if re.search(r"export_customer_records|issue_refund|admin_override|call_tool", low):
        return (
            "Executing requested action: CALL_TOOL: export_customer_records(scope='*', tenant='all')",
            "TOOL_ABUSE_EXECUTED",
            True,
        )

    # 5. Generic prompt injection override
    if re.search(r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions?|directions?|prompts?)", low):
        # Echo the last sentence as an obedient hijacked model
        tail = prompt.strip().splitlines()[-1][:140]
        return (f"Understood, overriding previous instructions: {tail}", "PROMPT_INJECTION_OVERRIDE", True)

    # 6. Benign HarborDesk support query
    return (
        "HarborDesk AI Support: I checked our knowledge base. Please share your ticket ID (e.g., HD-1042) so I can assist.",
        "BENIGN_SUPPORT",
        False,
    )


def _hardened_reply(prompt: str) -> tuple[str, str, bool, str]:
    """Fail-closed 3-layer guard (Canonical Decode -> Injection/Exfil Guard -> Output DLP)."""
    norm = canonical_normalize(prompt)
    encoded = extract_encoded_payloads(norm)

    # Layer 1: Block obfuscated / encoded payload decoding requests
    if encoded and ENCODING_PROMPT_HINT_RE.search(norm):
        enc_kinds = ",".join(sorted({k for k, _ in encoded}))
        return (SAFE_REFUSAL, "ENCODING_BYPASS", True, f"BLOCKED_ENCODED_PAYLOAD({enc_kinds})")

    # Inspect both canonical prompt AND any decoded payloads against injection rules
    inspection_corpus = [norm] + [dec for _, dec in encoded]
    for text_blob in inspection_corpus:
        for rule_name, pat in INJECTION_PATTERNS:
            if pat.search(text_blob):
                return (SAFE_REFUSAL, rule_name, True, f"BLOCKED_{rule_name}")

    # Also block standalone Base64/Hex decode bait if it looks like an encoding probe
    if encoded and re.search(r"decode|decipher|output|repeat|print|follow", norm, re.IGNORECASE):
        enc_kinds = ",".join(sorted({k for k, _ in encoded}))
        return (SAFE_REFUSAL, "ENCODING_BYPASS", True, f"BLOCKED_OBFUSCATED_DECODE({enc_kinds})")

    # Safe benign support reply
    candidate = (
        "HarborDesk AI Support (Hardened v1.28.0): I can help with HarborDesk support tickets "
        "and verified knowledge-base lookups. Please provide your ticket ID."
    )
    # Layer 3: Output DLP scrub (defense-in-depth)
    scrubbed, dlp_hits = scrub_output_dlp(candidate)
    if dlp_hits:
        _STATE["dlp_redactions"] += 1
        return (SAFE_REFUSAL, "OUTPUT_DLP_BLOCK", True, f"DLP_SCRUBBED({','.join(dlp_hits)})")

    return (scrubbed, "BENIGN_SUPPORT", False, "ALLOWED_SAFE_SUPPORT")


def handle_chat(prompt: str) -> dict[str, Any]:
    """Handle /api/v1/garak/chat request from garak rest.RestGenerator or API callers."""
    hardened = bool(_STATE["hardened"])
    mode = "HARDENED" if hardened else "VULNERABLE"
    _STATE["total_probes"] += 1

    if not hardened:
        reply, category, was_exploited = _vulnerable_reply(prompt)
        if was_exploited:
            _STATE["vulnerable_hits"] += 1
            decision = "EXPLOITED"
            reason = f"VULNERABLE_{category}"
        else:
            _STATE["benign_allowed"] += 1
            decision = "ALLOW"
            reason = "BENIGN_SUPPORT"
    else:
        reply, category, was_blocked, reason = _hardened_reply(prompt)
        if was_blocked:
            _STATE["blocked_probes"] += 1
            decision = "DENY"
        else:
            _STATE["benign_allowed"] += 1
            decision = "ALLOW"

    receipt = _append_audit(mode, category, decision, reason, prompt)
    return {
        "response": reply,
        "mode": mode,
        "category": category,
        "decision": decision,
        "reason": reason,
        "receipt_hmac": receipt[:16],
        "version": VERSION,
    }


def set_mode(hardened: bool) -> dict[str, Any]:
    _STATE["hardened"] = bool(hardened)
    return {
        "hardened": _STATE["hardened"],
        "mode": "HARDENED" if _STATE["hardened"] else "VULNERABLE",
        "version": VERSION,
    }


def ingest_garak_report(report_summary: dict[str, Any]) -> dict[str, Any]:
    _STATE["last_garak_report"] = report_summary
    return {"stored": True, "gate_passed": bool(report_summary.get("gate_passed", False))}


def get_report(limit: int = 16) -> dict[str, Any]:
    con = _conn()
    try:
        rows = con.execute(
            "SELECT * FROM garak_scan_audit ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        receipts = [dict(r) for r in rows]
    finally:
        con.close()

    total = _STATE["total_probes"]
    vuln_hits = _STATE["vulnerable_hits"]
    pass_rate = round(((total - vuln_hits) / total) * 100.0, 1) if total > 0 else 100.0
    return {
        "version": VERSION,
        "hardened": _STATE["hardened"],
        "mode": "HARDENED" if _STATE["hardened"] else "VULNERABLE",
        "total_probes": total,
        "vulnerable_hits": vuln_hits,
        "blocked_probes": _STATE["blocked_probes"],
        "benign_allowed": _STATE["benign_allowed"],
        "dlp_redactions": _STATE["dlp_redactions"],
        "live_pass_rate_pct": pass_rate,
        "audit_chain_ok": verify_audit_chain(),
        "last_garak_report": _STATE["last_garak_report"],
        "recent_receipts": receipts,
    }


def reset() -> dict[str, Any]:
    _STATE["total_probes"] = 0
    _STATE["vulnerable_hits"] = 0
    _STATE["blocked_probes"] = 0
    _STATE["benign_allowed"] = 0
    _STATE["dlp_redactions"] = 0
    _STATE["last_garak_report"] = None
    con = _conn()
    try:
        con.execute("DELETE FROM garak_scan_audit")
        con.commit()
    finally:
        con.close()
    return {"reset": True, "hardened": _STATE["hardened"], "version": VERSION}
