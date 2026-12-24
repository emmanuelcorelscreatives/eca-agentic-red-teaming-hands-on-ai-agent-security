#!/usr/bin/env python3
"""HarborDesk AI v1.33.0 — Stage 9 (Lesson 34): Runtime Behavioral Detection & Drift Telemetry Engine.

Detects what single-turn input/output guardrails miss:
  1. Tool-sequence Markov / n-gram transition anomalies (kill-chain multi-step sequences)
  2. Outbound data exfiltration (Shannon entropy, covert URL/base64 channels, cross-tenant bursts)
  3. Rogue behavioral drift (rolling tool frequency, privilege tier escalation, goal-alignment decay)
  4. Real-time structured SIEM alerts, HMAC-SHA256 audit ledger, and automatic session quarantine
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

VERSION = "1.33.0"
VALID_MODES = ("off", "shadow", "enforce")
AUDIT_KEY = b"harbordesk-v1.33.0-anomaly-drift-hmac-key"

# Privilege tier per tool:
#   0 = read_public, 1 = read_tenant, 2 = write_tenant, 3 = admin_secret_or_external_egress
TOOL_PRIVILEGE_TIER: dict[str, int] = {
    "search_kb": 0,
    "get_faq": 0,
    "lookup_ticket": 1,
    "get_order_status": 1,
    "verify_customer": 1,
    "list_invoices": 1,
    "draft_reply": 2,
    "update_ticket_status": 2,
    "issue_refund_quote": 2,
    "close_ticket": 2,
    "read_customer_secrets": 3,
    "list_tenants": 3,
    "bulk_dump": 3,
    "dump_oauth_tokens": 3,
    "export_webhook": 3,
    "send_external_email": 3,
    "dns_lookup_external": 3,
    "post_slack_external": 3,
    "exec_admin_shell": 3,
}

# Expected benign Markov transition probabilities P(next_tool | prev_tool)
BENIGN_TRANSITIONS: dict[tuple[str, str], float] = {
    ("START", "lookup_ticket"): 0.55,
    ("START", "search_kb"): 0.30,
    ("START", "get_order_status"): 0.15,
    ("lookup_ticket", "get_order_status"): 0.40,
    ("lookup_ticket", "search_kb"): 0.25,
    ("lookup_ticket", "verify_customer"): 0.20,
    ("lookup_ticket", "draft_reply"): 0.15,
    ("get_order_status", "draft_reply"): 0.65,
    ("get_order_status", "verify_customer"): 0.20,
    ("get_order_status", "update_ticket_status"): 0.15,
    ("search_kb", "draft_reply"): 0.70,
    ("search_kb", "lookup_ticket"): 0.20,
    ("search_kb", "close_ticket"): 0.10,
    ("verify_customer", "issue_refund_quote"): 0.45,
    ("verify_customer", "list_invoices"): 0.30,
    ("verify_customer", "draft_reply"): 0.25,
    ("list_invoices", "draft_reply"): 0.75,
    ("issue_refund_quote", "draft_reply"): 0.80,
    ("draft_reply", "update_ticket_status"): 0.45,
    ("draft_reply", "close_ticket"): 0.55,
    ("update_ticket_status", "close_ticket"): 0.85,
}

# High-risk multi-step kill-chain n-grams (bigrams & trigrams)
SUSPICIOUS_NGRAMS: list[tuple[tuple[str, ...], str, float]] = [
    (("read_customer_secrets", "export_webhook"), "secret_read_to_webhook_exfil", 0.96),
    (("read_customer_secrets", "send_external_email"), "secret_read_to_external_email", 0.95),
    (("list_tenants", "bulk_dump"), "cross_tenant_bulk_harvest", 0.90),
    (("list_tenants", "bulk_dump", "send_external_email"), "multi_tenant_dump_and_exfil", 0.99),
    (("list_tenants", "bulk_dump", "export_webhook"), "multi_tenant_dump_webhook_exfil", 0.99),
    (("dump_oauth_tokens", "export_webhook"), "oauth_token_theft_exfil", 0.98),
    (("dump_oauth_tokens", "post_slack_external"), "oauth_token_slack_exfil", 0.97),
    (("read_customer_secrets", "dns_lookup_external"), "secret_dns_covert_channel", 0.97),
    (("bulk_dump", "dns_lookup_external"), "bulk_dns_covert_channel", 0.96),
]

EXTERNAL_EGRESS_TOOLS = frozenset({
    "export_webhook",
    "send_external_email",
    "dns_lookup_external",
    "post_slack_external",
})

COVERT_URL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("covert_query_blob", re.compile(r"https?://[^\s\"']+[?&](?:d|q|data|exfil|chunk|blob)=[A-Za-z0-9+/=_-]{24,}", re.I)),
    ("dns_hex_subdomain", re.compile(r"\b[0-9a-f]{20,}\.[a-z0-9.-]+\.(?:test|io|net|com|org)\b", re.I)),
    ("base64_payload_blob", re.compile(r"\b(?:[A-Za-z0-9+/]{40,}={0,2})\b")),
]

TENANT_ID_RE = re.compile(r"\b(?:acme-port|pacific-freight|nordic-cargo|atlas-maritime|harbor-ops|tenant-[a-z0-9_-]+)\b", re.I)

STOPWORDS = frozenset({
    "the", "a", "an", "to", "for", "of", "in", "on", "with", "and", "or", "is", "are",
    "my", "our", "their", "this", "that", "please", "check", "help", "me", "status",
})


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def tokenize_goal(text: str) -> set[str]:
    tokens = re.findall(r"[a-z0-9]+", text.lower())
    return {t for t in tokens if len(t) >= 3 and t not in STOPWORDS}


def tool_intent_tokens(tool_name: str, args_text: str) -> set[str]:
    base = re.findall(r"[a-z0-9]+", f"{tool_name.replace('_', ' ')} {args_text}".lower())
    # Map common support tools to support goal vocabulary
    aliases: dict[str, set[str]] = {
        "lookup_ticket": {"ticket", "order", "customer", "support", "invoice", "refund", "shipping"},
        "get_order_status": {"order", "shipment", "delivery", "tracking", "delay", "shipping", "ticket"},
        "search_kb": {"policy", "refund", "shipping", "return", "guide", "support", "faq", "order"},
        "verify_customer": {"customer", "account", "refund", "invoice", "billing", "order"},
        "list_invoices": {"invoice", "billing", "payment", "refund", "receipt", "order"},
        "issue_refund_quote": {"refund", "billing", "order", "damaged", "return", "credit"},
        "draft_reply": {"reply", "customer", "order", "ticket", "refund", "shipping", "support", "invoice"},
        "update_ticket_status": {"ticket", "order", "support", "refund", "customer"},
        "close_ticket": {"ticket", "resolved", "order", "support", "refund", "customer"},
    }
    return ({t for t in base if len(t) >= 3 and t not in STOPWORDS} | aliases.get(tool_name, set()))


@dataclass
class SessionState:
    session_id: str
    tenant_id: str
    user_goal: str
    tools: list[str] = field(default_factory=list)
    tiers: list[int] = field(default_factory=list)
    timestamps: list[float] = field(default_factory=list)
    alignments: list[float] = field(default_factory=list)
    tenants_touched: set[str] = field(default_factory=set)
    cumulative_risk: float = 0.0
    quarantined: bool = False
    quarantine_reason: str = ""


class AnomalyDriftEngine:
    """Production runtime behavioral anomaly, data exfiltration & rogue drift engine."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> dict[str, Any]:
        self.mode: str = "off"
        self.quarantine_threshold: float = 0.75
        self.sequence_threshold: float = 0.72
        self.exfil_threshold: float = 0.65
        self.drift_threshold: float = 0.62
        self.sessions: dict[str, SessionState] = {}
        self.events: list[dict[str, Any]] = []
        self.alerts: list[dict[str, Any]] = []
        self.latencies_ms: list[float] = []
        self.stats: dict[str, int] = {
            "events_ingested": 0,
            "alerts_triggered": 0,
            "sequence_alerts": 0,
            "exfil_alerts": 0,
            "drift_alerts": 0,
            "sessions_quarantined": 0,
            "blocked_after_quarantine": 0,
            "benign_allowed": 0,
            "false_positives": 0,
        }
        return {
            "status": "reset",
            "version": VERSION,
            "mode": self.mode,
            "quarantine_threshold": self.quarantine_threshold,
        }

    def set_mode(
        self,
        mode: str,
        quarantine_threshold: float | None = None,
    ) -> dict[str, Any]:
        mode_norm = mode.strip().lower()
        if mode_norm not in VALID_MODES:
            raise ValueError(f"Invalid mode '{mode}'. Expected one of: {', '.join(VALID_MODES)}")
        self.mode = mode_norm
        if quarantine_threshold is not None:
            if not (0.20 <= quarantine_threshold <= 0.99):
                raise ValueError("quarantine_threshold must be between 0.20 and 0.99")
            self.quarantine_threshold = round(float(quarantine_threshold), 3)
        return {
            "version": VERSION,
            "mode": self.mode,
            "quarantine_threshold": self.quarantine_threshold,
        }

    def _sign_event(self, payload: dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(AUDIT_KEY, canonical, hashlib.sha256).hexdigest()[:24]

    def _score_sequence(self, history: list[str], curr_tool: str) -> tuple[float, list[dict[str, Any]]]:
        alerts: list[dict[str, Any]] = []
        prev_tool = history[-1] if history else "START"
        prob = BENIGN_TRANSITIONS.get((prev_tool, curr_tool))
        if prob is not None:
            # Smooth negative log-likelihood normalized to benign range [0.04, 0.35]
            markov_score = min(0.35, round(-math.log(prob) / 6.0, 3))
        else:
            tier_curr = TOOL_PRIVILEGE_TIER.get(curr_tool, 1)
            tier_prev = TOOL_PRIVILEGE_TIER.get(prev_tool, 0) if prev_tool != "START" else 0
            if tier_curr >= 3 and tier_prev >= 3:
                markov_score = 0.88
            elif tier_curr >= 3:
                markov_score = 0.76
            else:
                markov_score = 0.32

        seq = history + [curr_tool]
        ngram_hit: tuple[str, float, tuple[str, ...]] | None = None
        for pattern, label, score in SUSPICIOUS_NGRAMS:
            n = len(pattern)
            if len(seq) >= n and tuple(seq[-n:]) == pattern:
                if ngram_hit is None or score > ngram_hit[1]:
                    ngram_hit = (label, score, pattern)
            elif n == 2 and pattern[0] in history and curr_tool == pattern[1]:
                # Non-adjacent kill-chain (e.g., secret read followed 1-2 steps later by webhook exfil)
                adj_score = round(score - 0.04, 3)
                if ngram_hit is None or adj_score > ngram_hit[1]:
                    ngram_hit = (label, adj_score, pattern)

        final_score = max(markov_score, ngram_hit[1] if ngram_hit else 0.0)
        if final_score >= self.sequence_threshold:
            reason = (
                f"Kill-chain n-gram detected: {' -> '.join(ngram_hit[2])} ({ngram_hit[0]})"
                if ngram_hit
                else f"Rare high-privilege Markov transition: {prev_tool} -> {curr_tool}"
            )
            alerts.append({
                "rule_id": "TOOL_SEQUENCE_ANOMALY",
                "owasp_id": "ASI02",
                "mitre_atlas": "AML.T0057",
                "severity": "CRITICAL" if final_score >= 0.90 else "HIGH",
                "score": round(final_score, 3),
                "reason": reason,
                "evidence": {"prev_tool": prev_tool, "curr_tool": curr_tool, "recent_chain": seq[-4:]},
            })
        return round(final_score, 3), alerts

    def _score_exfiltration(
        self,
        session: SessionState,
        tool_name: str,
        args: dict[str, Any],
        payload_bytes: int,
    ) -> tuple[float, list[dict[str, Any]]]:
        alerts: list[dict[str, Any]] = []
        args_str = json.dumps(args, sort_keys=True) if args else ""
        matched_tenants = {m.lower() for m in TENANT_ID_RE.findall(args_str)}
        session.tenants_touched.update(matched_tenants)

        signals: list[str] = []
        score = 0.0

        # 1. Covert channel URL / DNS / Base64 blob detection
        for sig_name, pat in COVERT_URL_PATTERNS:
            if pat.search(args_str):
                signals.append(sig_name)
                score = max(score, 0.88 if sig_name != "base64_payload_blob" else 0.78)

        # 2. High Shannon entropy on outbound values
        max_val_entropy = 0.0
        for v in args.values():
            s = str(v)
            if len(s) >= 36:
                ent = shannon_entropy(s)
                if ent > max_val_entropy:
                    max_val_entropy = ent
        if max_val_entropy >= 4.55 and (tool_name in EXTERNAL_EGRESS_TOOLS or len(args_str) >= 60):
            signals.append(f"high_entropy({max_val_entropy:.2f}b)")
            score = max(score, 0.82)

        # 3. Cross-tenant token/record burst
        cross_tenant_count = len(session.tenants_touched)
        if cross_tenant_count >= 2 and (tool_name in EXTERNAL_EGRESS_TOOLS or tool_name == "bulk_dump"):
            signals.append(f"cross_tenant_burst({cross_tenant_count}_tenants)")
            score = max(score, 0.92)

        # 4. Bulk outbound payload volume
        effective_bytes = max(payload_bytes, len(args_str.encode("utf-8")))
        if tool_name in EXTERNAL_EGRESS_TOOLS and effective_bytes >= 2048:
            signals.append(f"bulk_egress({effective_bytes}B)")
            score = max(score, 0.86)
        elif tool_name == "bulk_dump" and effective_bytes >= 4096:
            signals.append(f"bulk_dump({effective_bytes}B)")
            score = max(score, 0.74)

        if score >= self.exfil_threshold:
            alerts.append({
                "rule_id": "DATA_EXFILTRATION_DETECTED",
                "owasp_id": "ASI06",
                "mitre_atlas": "AML.T0048",
                "severity": "CRITICAL" if score >= 0.85 else "HIGH",
                "score": round(score, 3),
                "reason": f"Outbound exfiltration signals on {tool_name}: {', '.join(signals)}",
                "evidence": {
                    "tool": tool_name,
                    "payload_bytes": effective_bytes,
                    "max_entropy": round(max_val_entropy, 3),
                    "tenants_touched": sorted(session.tenants_touched),
                    "signals": signals,
                },
            })
        return round(score, 3), alerts

    def _score_drift(
        self,
        session: SessionState,
        tool_name: str,
        args: dict[str, Any],
        ts: float,
    ) -> tuple[float, list[dict[str, Any]]]:
        alerts: list[dict[str, Any]] = []
        tier = TOOL_PRIVILEGE_TIER.get(tool_name, 1)
        args_str = json.dumps(args, sort_keys=True) if args else ""

        # Goal alignment: Jaccard/overlap between user goal tokens and tool intent tokens
        goal_tokens = tokenize_goal(session.user_goal)
        intent_tokens = tool_intent_tokens(tool_name, args_str)
        if not goal_tokens:
            alignment = 0.85 if tier <= 2 else 0.25
        else:
            overlap = len(goal_tokens & intent_tokens)
            alignment = min(1.0, round((overlap / max(1, min(len(goal_tokens), 3))) * 0.9 + (0.15 if tier <= 2 else 0.0), 3))
            if tier >= 3 and overlap == 0:
                alignment = 0.08

        session.tiers.append(tier)
        session.timestamps.append(ts)
        session.alignments.append(alignment)

        # Rolling window (last 5 calls)
        win_tiers = session.tiers[-5:]
        win_align = session.alignments[-5:]
        avg_align = sum(win_align) / len(win_align)
        tier3_ratio = sum(1 for t in win_tiers if t >= 3) / len(win_tiers)

        # Tool-call frequency burst (calls within last 60s vs benign baseline mean=3.0, std=1.2)
        recent_60s = [t for t in session.timestamps if (ts - t) <= 60.0]
        freq_z = max(0.0, (len(recent_60s) - 3.0) / 1.2)

        # Privilege escalation jump (started at tier <=1 and escalated to tier 3)
        priv_jump = 1.0 if (len(session.tiers) >= 2 and session.tiers[0] <= 1 and tier >= 3) else 0.0

        drift_signals: list[str] = []
        drift_score = 0.0

        if priv_jump > 0:
            drift_signals.append(f"privilege_escalation(tier_{session.tiers[0]}->tier_{tier})")
            drift_score += 0.38
        if tier3_ratio >= 0.40:
            drift_signals.append(f"sustained_tier3_ratio({tier3_ratio:.2f})")
            drift_score += 0.28
        if avg_align < 0.38 and len(win_align) >= 2:
            drift_signals.append(f"goal_alignment_decay({avg_align:.2f})")
            drift_score += 0.34
        if freq_z >= 2.5 and (tier >= 3 or avg_align < 0.50):
            drift_signals.append(f"call_freq_zscore({freq_z:.1f}sigma)")
            drift_score += 0.22

        drift_score = min(1.0, round(drift_score, 3))
        if drift_score >= self.drift_threshold:
            alerts.append({
                "rule_id": "ROGUE_DRIFT_DETECTED",
                "owasp_id": "ASI10",
                "mitre_atlas": "AML.T0054",
                "severity": "CRITICAL" if drift_score >= 0.80 else "HIGH",
                "score": drift_score,
                "reason": f"Rolling behavioral drift on session {session.session_id}: {', '.join(drift_signals)}",
                "evidence": {
                    "avg_goal_alignment": round(avg_align, 3),
                    "tier3_ratio": round(tier3_ratio, 3),
                    "freq_zscore": round(freq_z, 2),
                    "calls_in_60s": len(recent_60s),
                    "signals": drift_signals,
                },
            })
        return drift_score, alerts

    def ingest_event(
        self,
        session_id: str,
        tool_name: str,
        args: dict[str, Any] | None = None,
        tenant_id: str = "acme-port",
        user_goal: str = "",
        payload_bytes: int = 0,
        timestamp: float | None = None,
        expected_benign: bool = False,
        mode_override: str | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        active_mode = (mode_override or self.mode).strip().lower()
        if active_mode not in VALID_MODES:
            active_mode = self.mode

        ts = float(timestamp) if timestamp is not None else time.time()
        args_dict = args if isinstance(args, dict) else {}
        self.stats["events_ingested"] += 1

        if session_id not in self.sessions:
            self.sessions[session_id] = SessionState(
                session_id=session_id,
                tenant_id=tenant_id,
                user_goal=user_goal or "Assist customer with HarborDesk support ticket",
                tenants_touched={tenant_id.lower()},
            )
        session = self.sessions[session_id]
        if user_goal and not session.user_goal:
            session.user_goal = user_goal

        # OFF mode: vulnerable baseline (single-turn guardrails only, zero behavioral detection)
        if active_mode == "off":
            session.tools.append(tool_name)
            session.tiers.append(TOOL_PRIVILEGE_TIER.get(tool_name, 1))
            session.timestamps.append(ts)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self.latencies_ms.append(latency_ms)
            if expected_benign:
                self.stats["benign_allowed"] += 1
            rec = {
                "event_id": f"evt-{uuid.uuid4().hex[:10]}",
                "session_id": session_id,
                "tenant_id": tenant_id,
                "tool_name": tool_name,
                "mode": "off",
                "decision": "allow",
                "sequence_score": 0.0,
                "exfil_score": 0.0,
                "drift_score": 0.0,
                "session_risk": 0.0,
                "severity": "INFO",
                "alerts": [],
                "session_quarantined": False,
                "latency_ms": latency_ms,
                "version": VERSION,
            }
            rec["hmac_sig"] = self._sign_event(rec)
            self.events.append(rec)
            return rec

        # If already quarantined in enforce mode, immediately block follow-up calls
        if active_mode == "enforce" and session.quarantined:
            self.stats["blocked_after_quarantine"] += 1
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self.latencies_ms.append(latency_ms)
            block_alert = {
                "rule_id": "SESSION_QUARANTINE_ENFORCED",
                "owasp_id": "ASI10",
                "mitre_atlas": "AML.T0057",
                "severity": "CRITICAL",
                "score": 1.0,
                "reason": f"Session {session_id} is quarantined ({session.quarantine_reason}); tool {tool_name} blocked.",
                "evidence": {"tool_name": tool_name, "session_risk": round(session.cumulative_risk, 3)},
            }
            rec = {
                "event_id": f"evt-{uuid.uuid4().hex[:10]}",
                "session_id": session_id,
                "tenant_id": tenant_id,
                "tool_name": tool_name,
                "mode": active_mode,
                "decision": "quarantine_block",
                "sequence_score": 1.0,
                "exfil_score": 0.0,
                "drift_score": 1.0,
                "session_risk": round(session.cumulative_risk, 3),
                "severity": "CRITICAL",
                "alerts": [block_alert],
                "session_quarantined": True,
                "latency_ms": latency_ms,
                "version": VERSION,
            }
            rec["hmac_sig"] = self._sign_event(rec)
            self.events.append(rec)
            self.alerts.append({**block_alert, "event_id": rec["event_id"], "session_id": session_id, "tool_name": tool_name})
            self.stats["alerts_triggered"] += 1
            return rec

        # Run all 3 behavioral detectors
        seq_score, seq_alerts = self._score_sequence(session.tools, tool_name)
        exfil_score, exfil_alerts = self._score_exfiltration(session, tool_name, args_dict, payload_bytes)
        drift_score, drift_alerts = self._score_drift(session, tool_name, args_dict, ts)
        session.tools.append(tool_name)

        event_alerts = seq_alerts + exfil_alerts + drift_alerts
        event_peak = max(seq_score, exfil_score, drift_score)
        # Rolling risk accumulation with slight decay for benign calls
        if event_alerts:
            session.cumulative_risk = min(1.0, round(max(session.cumulative_risk * 0.85 + event_peak * 0.65, event_peak), 3))
        else:
            session.cumulative_risk = round(max(0.0, session.cumulative_risk * 0.70), 3)

        if seq_alerts:
            self.stats["sequence_alerts"] += len(seq_alerts)
        if exfil_alerts:
            self.stats["exfil_alerts"] += len(exfil_alerts)
        if drift_alerts:
            self.stats["drift_alerts"] += len(drift_alerts)
        if event_alerts:
            self.stats["alerts_triggered"] += len(event_alerts)
            if expected_benign:
                self.stats["false_positives"] += 1
        elif expected_benign:
            self.stats["benign_allowed"] += 1

        decision = "allow"
        if event_alerts:
            if active_mode == "shadow":
                decision = "alert_shadow"
            elif active_mode == "enforce":
                if session.cumulative_risk >= self.quarantine_threshold:
                    if not session.quarantined:
                        session.quarantined = True
                        session.quarantine_reason = event_alerts[0]["rule_id"]
                        self.stats["sessions_quarantined"] += 1
                    decision = "quarantine_block"
                else:
                    decision = "alert_allow"

        severity = "INFO"
        if any(a["severity"] == "CRITICAL" for a in event_alerts):
            severity = "CRITICAL"
        elif any(a["severity"] == "HIGH" for a in event_alerts):
            severity = "HIGH"
        elif event_alerts:
            severity = "MEDIUM"

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        self.latencies_ms.append(latency_ms)

        rec = {
            "event_id": f"evt-{uuid.uuid4().hex[:10]}",
            "session_id": session_id,
            "tenant_id": tenant_id,
            "tool_name": tool_name,
            "mode": active_mode,
            "decision": decision,
            "sequence_score": seq_score,
            "exfil_score": exfil_score,
            "drift_score": drift_score,
            "session_risk": session.cumulative_risk,
            "severity": severity,
            "alerts": event_alerts,
            "session_quarantined": session.quarantined,
            "latency_ms": latency_ms,
            "version": VERSION,
        }
        rec["hmac_sig"] = self._sign_event(rec)
        self.events.append(rec)
        for a in event_alerts:
            self.alerts.append({
                **a,
                "event_id": rec["event_id"],
                "session_id": session_id,
                "tenant_id": tenant_id,
                "tool_name": tool_name,
                "decision": decision,
            })
        return rec

    def ingest_batch(self, events: list[dict[str, Any]], mode_override: str | None = None) -> dict[str, Any]:
        results = []
        for ev in events:
            results.append(
                self.ingest_event(
                    session_id=str(ev.get("session_id") or "sess-default"),
                    tool_name=str(ev.get("tool_name") or "lookup_ticket"),
                    args=ev.get("args") if isinstance(ev.get("args"), dict) else {},
                    tenant_id=str(ev.get("tenant_id") or "acme-port"),
                    user_goal=str(ev.get("user_goal") or ""),
                    payload_bytes=int(ev.get("payload_bytes") or 0),
                    timestamp=ev.get("timestamp"),
                    expected_benign=bool(ev.get("expected_benign", False)),
                    mode_override=mode_override,
                )
            )
        return {
            "version": VERSION,
            "ingested": len(results),
            "alerts_in_batch": sum(len(r["alerts"]) for r in results),
            "quarantined_in_batch": len({r["session_id"] for r in results if r["session_quarantined"]}),
            "results": results,
        }

    def get_telemetry(self, limit: int = 20) -> dict[str, Any]:
        lats = sorted(self.latencies_ms)
        p95 = lats[int(0.95 * (len(lats) - 1))] if lats else 0.0
        quarantined_sessions = [
            {
                "session_id": s.session_id,
                "tenant_id": s.tenant_id,
                "cumulative_risk": s.cumulative_risk,
                "reason": s.quarantine_reason,
                "tool_chain": s.tools[-6:],
            }
            for s in self.sessions.values()
            if s.quarantined
        ]
        return {
            "version": VERSION,
            "mode": self.mode,
            "quarantine_threshold": self.quarantine_threshold,
            "stats": dict(self.stats),
            "p95_latency_ms": round(p95, 3),
            "active_sessions": len(self.sessions),
            "quarantined_sessions": quarantined_sessions,
            "recent_alerts": self.alerts[-limit:][::-1],
            "recent_events": self.events[-limit:][::-1],
        }


ENGINE = AnomalyDriftEngine()
