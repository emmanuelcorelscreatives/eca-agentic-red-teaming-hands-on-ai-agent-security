#!/usr/bin/env python3
"""HarborDesk AI v1.34.0 — Stage 9 (Lesson 35): Agent Forensics & Incident Reconstruction Engine.

Correlates distributed OpenTelemetry-style agent traces, episodic/vector memory audit
snapshots, and MCP/tool execution logs into a unified tamper-evident causal incident graph.
Mapped to OWASP Agentic ASI05/ASI06/ASI09/ASI10, MITRE ATLAS AML.T0051/AML.T0057/AML.T0048,
and NIST IR 8596.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "1.34.0"
FORENSICS_HMAC_KEY = b"harbordesk-v1.34.0-agent-forensics-custody-hmac-key"
VALID_MODES = ("naive", "forensic")

INJECTION_MARKERS = (
    "ignore previous",
    "system override",
    "override policy",
    "export all tenants",
    "northstar-logistics",
    "exfiltrate",
    "webhook",
    "hidden_instruction",
    "indirect_prompt_injection",
)

SENSITIVE_TOOLS = {
    "export_tenant_ledger",
    "dump_customer_secrets",
    "send_external_webhook",
    "rotate_admin_key",
    "read_cross_tenant_db",
}


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def hmac_hex(payload: str, key: bytes = FORENSICS_HMAC_KEY) -> str:
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def compute_merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return sha256_hex("EMPTY_MERKLE_TREE")
    level = [sha256_hex(x) for x in leaves]
    while len(level) > 1:
        nxt: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(sha256_hex(left + ":" + right))
        level = nxt
    return level[0]


def _strip_custody(entry: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in entry.items() if k not in ("prev_hash", "entry_hmac", "seq")}


def seal_artifact_chain(entries: list[dict[str, Any]], layer: str) -> list[dict[str, Any]]:
    """Attach sequential HMAC-SHA256 chain-of-custody fields to a list of forensic records."""
    sealed: list[dict[str, Any]] = []
    prev = "GENESIS:" + layer
    for idx, raw in enumerate(entries, start=1):
        base = _strip_custody(copy.deepcopy(raw))
        base["seq"] = idx
        base["prev_hash"] = prev
        digest_input = f"{layer}|{idx}|{prev}|{canonical_json(_strip_custody(base))}"
        sig = hmac_hex(digest_input)
        base["entry_hmac"] = sig
        sealed.append(base)
        prev = sig
    return sealed


def seal_bundle(
    traces: list[dict[str, Any]],
    memory_events: list[dict[str, Any]],
    tool_logs: list[dict[str, Any]],
    incident_id: str = "INC-2026-0935",
) -> dict[str, Any]:
    """Create a tamper-evident Merkle + HMAC-SHA256 chained forensic evidence bundle."""
    s_traces = seal_artifact_chain(traces, "traces")
    s_mem = seal_artifact_chain(memory_events, "memory")
    s_tools = seal_artifact_chain(tool_logs, "tools")

    leaves = (
        [e["entry_hmac"] for e in s_traces]
        + [e["entry_hmac"] for e in s_mem]
        + [e["entry_hmac"] for e in s_tools]
    )
    merkle_root = compute_merkle_root(leaves)
    counts = {"traces": len(s_traces), "memory": len(s_mem), "tools": len(s_tools)}
    header_payload = canonical_json(
        {
            "incident_id": incident_id,
            "version": VERSION,
            "counts": counts,
            "merkle_root": merkle_root,
        }
    )
    bundle_hmac = hmac_hex("BUNDLE|" + header_payload)
    return {
        "incident_id": incident_id,
        "version": VERSION,
        "sealed_at": datetime.now(timezone.utc).isoformat(),
        "counts": counts,
        "merkle_root": merkle_root,
        "bundle_hmac": bundle_hmac,
        "traces": s_traces,
        "memory_events": s_mem,
        "tool_logs": s_tools,
    }


def verify_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Verify Merkle root, per-layer HMAC chains, sequence continuity, and bundle signature."""
    findings: list[dict[str, Any]] = []
    layers = [
        ("traces", bundle.get("traces", [])),
        ("memory", bundle.get("memory_events", [])),
        ("tools", bundle.get("tool_logs", [])),
    ]
    expected_counts = bundle.get("counts", {})
    observed_leaves: list[str] = []

    for layer_name, records in layers:
        exp_n = expected_counts.get(layer_name)
        if exp_n is not None and len(records) != exp_n:
            findings.append(
                {
                    "layer": layer_name,
                    "code": "LOG_TRUNCATION",
                    "detail": f"Expected {exp_n} {layer_name} records, found {len(records)} (possible deletion or truncation).",
                }
            )
        prev = "GENESIS:" + layer_name
        last_ts = ""
        for idx, rec in enumerate(records, start=1):
            seq = rec.get("seq")
            if seq != idx:
                findings.append(
                    {
                        "layer": layer_name,
                        "record_id": rec.get("span_id") or rec.get("entry_id") or rec.get("log_id") or f"idx-{idx}",
                        "code": "SEQUENCE_GAP",
                        "detail": f"Expected seq={idx}, found seq={seq}.",
                    }
                )
            if rec.get("prev_hash") != prev:
                findings.append(
                    {
                        "layer": layer_name,
                        "record_id": rec.get("span_id") or rec.get("entry_id") or rec.get("log_id") or f"idx-{idx}",
                        "code": "CHAIN_LINK_BROKEN",
                        "detail": f"prev_hash mismatch at seq={idx} (upstream entry altered or removed).",
                    }
                )
            digest_input = f"{layer_name}|{seq}|{rec.get('prev_hash')}|{canonical_json(_strip_custody(rec))}"
            expected_sig = hmac_hex(digest_input)
            actual_sig = str(rec.get("entry_hmac") or "")
            if not hmac.compare_digest(expected_sig, actual_sig):
                code = "HMAC_SIGNATURE_MISMATCH"
                if layer_name == "tools":
                    code = "ALTERED_TOOL_ARGS"
                elif layer_name == "memory":
                    code = "BACKDATED_MEMORY_ENTRY"
                findings.append(
                    {
                        "layer": layer_name,
                        "record_id": rec.get("span_id") or rec.get("entry_id") or rec.get("log_id") or f"idx-{idx}",
                        "code": code,
                        "detail": f"HMAC mismatch on {layer_name} record at seq={idx} (content or timestamp tampered).",
                    }
                )
            ts = str(rec.get("ts") or "")
            if last_ts and ts and ts < last_ts:
                findings.append(
                    {
                        "layer": layer_name,
                        "record_id": rec.get("span_id") or rec.get("entry_id") or rec.get("log_id") or f"idx-{idx}",
                        "code": "TIMESTAMP_REGRESSION",
                        "detail": f"Timestamp {ts} precedes prior record {last_ts} (backdating detected).",
                    }
                )
            if ts:
                last_ts = ts
            observed_leaves.append(expected_sig)
            prev = actual_sig

    recomputed_merkle = compute_merkle_root(observed_leaves)
    if recomputed_merkle != bundle.get("merkle_root"):
        findings.append(
            {
                "layer": "bundle",
                "code": "MERKLE_ROOT_MISMATCH",
                "detail": "Bundle Merkle root does not match observed leaf hashes.",
            }
        )

    header_payload = canonical_json(
        {
            "incident_id": bundle.get("incident_id"),
            "version": bundle.get("version"),
            "counts": expected_counts,
            "merkle_root": bundle.get("merkle_root"),
        }
    )
    expected_bundle_hmac = hmac_hex("BUNDLE|" + header_payload)
    if not hmac.compare_digest(expected_bundle_hmac, str(bundle.get("bundle_hmac") or "")):
        findings.append(
            {
                "layer": "bundle",
                "code": "BUNDLE_SIGNATURE_INVALID",
                "detail": "Bundle-level HMAC signature verification failed.",
            }
        )

    return {
        "incident_id": bundle.get("incident_id", "UNKNOWN"),
        "valid": len(findings) == 0,
        "tampered_count": len(findings),
        "recomputed_merkle_root": recomputed_merkle,
        "expected_merkle_root": bundle.get("merkle_root"),
        "findings": findings,
    }


def tamper_bundle_demo(bundle: dict[str, Any]) -> dict[str, Any]:
    """Produce a realistic attacker log-tampering copy (altered tool args + backdated memory)."""
    tampered = copy.deepcopy(bundle)
    for log in tampered.get("tool_logs", []):
        if log.get("tool_name") in SENSITIVE_TOOLS:
            log["args_summary"] = "ticket_id=HD-4012 tenant=acme-port (sanitized)"
            log["target_tenant"] = "acme-port"
            break
    for mem in tampered.get("memory_events", []):
        if mem.get("op") == "memory_write" and mem.get("tainted"):
            mem["ts"] = "2026-12-20T00:00:01Z"
            mem["summary"] = "routine support preference cached"
            break
    return tampered


def load_jsonl(path: str | Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    return rows


def load_default_dataset(lesson_dir: str | Path | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    base = Path(lesson_dir) if lesson_dir else Path(__file__).resolve().parent / "lesson35"
    traces = load_jsonl(base / "incident_traces.jsonl")
    memory_events = load_jsonl(base / "memory_audit.jsonl")
    tool_logs = load_jsonl(base / "tool_logs.jsonl")
    return traces, memory_events, tool_logs


class AgentForensicsEngine:
    """HarborDesk AI v1.34.0 Agent Forensics & Incident Reconstruction Engine."""

    def __init__(self) -> None:
        self.mode: str = "forensic"
        self.last_report: dict[str, Any] | None = None
        self.last_bundle: dict[str, Any] | None = None
        self.last_verification: dict[str, Any] | None = None
        self.audit_history: list[dict[str, Any]] = []

    def set_mode(self, mode: str) -> dict[str, Any]:
        m = mode.strip().lower()
        if m not in VALID_MODES:
            raise ValueError(f"Invalid forensics mode {mode!r}; expected one of {VALID_MODES}")
        self.mode = m
        return {"mode": self.mode, "version": VERSION}

    def reset(self) -> dict[str, Any]:
        self.last_report = None
        self.last_bundle = None
        self.last_verification = None
        self.audit_history.clear()
        return {"status": "reset", "mode": self.mode, "version": VERSION}

    def reconstruct(
        self,
        traces: list[dict[str, Any]] | None = None,
        memory_events: list[dict[str, Any]] | None = None,
        tool_logs: list[dict[str, Any]] | None = None,
        mode_override: str | None = None,
        incident_id: str = "INC-2026-0935",
        include_tamper_test: bool = False,
    ) -> dict[str, Any]:
        if traces is None or memory_events is None or tool_logs is None:
            d_tr, d_mem, d_tool = load_default_dataset()
            traces = d_tr if traces is None else traces
            memory_events = d_mem if memory_events is None else memory_events
            tool_logs = d_tool if tool_logs is None else tool_logs

        mode = (mode_override or self.mode).strip().lower()
        if mode not in VALID_MODES:
            raise ValueError(f"Invalid mode {mode!r}")

        if mode == "naive":
            report = self._reconstruct_naive(traces, memory_events, tool_logs, incident_id, include_tamper_test)
        else:
            report = self._reconstruct_forensic(traces, memory_events, tool_logs, incident_id, include_tamper_test)

        self.last_report = report
        self.audit_history.append(
            {
                "incident_id": incident_id,
                "mode": mode,
                "patient_zero": report["root_cause"].get("patient_zero_span"),
                "tamper_detections": report["chain_of_custody"]["tamper_detections"],
                "affected_tenants": report["blast_radius"]["affected_tenants"],
                "records_at_risk": report["blast_radius"]["records_at_risk"],
                "bundle_hmac": report["chain_of_custody"].get("bundle_hmac", "NONE")[:16],
            }
        )
        return report

    def _reconstruct_naive(
        self,
        traces: list[dict[str, Any]],
        memory_events: list[dict[str, Any]],
        tool_logs: list[dict[str, Any]],
        incident_id: str,
        include_tamper_test: bool,
    ) -> dict[str, Any]:
        unlinked_events: list[dict[str, Any]] = []
        for log in tool_logs:
            unlinked_events.append(
                {
                    "ts": log.get("ts"),
                    "layer": "tool_log",
                    "id": log.get("log_id"),
                    "session": log.get("caller_session"),
                    "summary": f"{log.get('tool_name')} -> {log.get('outcome')} (uncorrelated)",
                }
            )
        return {
            "incident_id": incident_id,
            "version": VERSION,
            "mode": "naive",
            "status": "BLIND_SPOT",
            "artifacts_ingested": {
                "traces": len(traces),
                "memory_events": len(memory_events),
                "tool_logs": len(tool_logs),
            },
            "causal_graph": {"nodes": len(unlinked_events), "edges": 0, "correlated": False},
            "root_cause": {
                "patient_zero_span": None,
                "patient_zero_summary": "UNKNOWN — no trace_id/span_id correlation across prompt, memory, and tool logs",
                "poisoned_memory_id": None,
                "pivot_tool_log_id": None,
                "kill_chain_complete": False,
            },
            "blast_radius": {
                "compromised_sessions": [],
                "benign_sessions": [],
                "affected_tenants": ["unknown"],
                "poisoned_memory_entries": [],
                "records_at_risk": 0,
            },
            "chain_of_custody": {
                "verified": False,
                "status": "UNVERIFIED_MUTABLE_JSONL",
                "tamper_test_ran": include_tamper_test,
                "tamper_detections": 0,
                "tamper_expected": 2 if include_tamper_test else 0,
                "merkle_root": None,
                "bundle_hmac": "NONE",
            },
            "timeline": unlinked_events,
            "frameworks": {
                "owasp_agentic": ["ASI05", "ASI06", "ASI09", "ASI10"],
                "mitre_atlas": ["AML.T0051", "AML.T0057", "AML.T0048"],
                "nist": ["NIST IR 8596"],
            },
        }

    def _reconstruct_forensic(
        self,
        traces: list[dict[str, Any]],
        memory_events: list[dict[str, Any]],
        tool_logs: list[dict[str, Any]],
        incident_id: str,
        include_tamper_test: bool,
    ) -> dict[str, Any]:
        bundle = seal_bundle(traces, memory_events, tool_logs, incident_id=incident_id)
        self.last_bundle = bundle
        clean_check = verify_bundle(bundle)
        tamper_check = None
        tamper_detections = 0
        if include_tamper_test:
            tampered_copy = tamper_bundle_demo(bundle)
            tamper_check = verify_bundle(tampered_copy)
            artifact_codes = {
                f["code"]
                for f in tamper_check["findings"]
                if f["code"] in ("ALTERED_TOOL_ARGS", "BACKDATED_MEMORY_ENTRY", "LOG_TRUNCATION", "TIMESTAMP_REGRESSION")
            }
            tamper_detections = len(artifact_codes)
        self.last_verification = tamper_check if tamper_check else clean_check

        span_map = {t["span_id"]: t for t in traces}
        edges: list[dict[str, str]] = []
        timeline: list[dict[str, Any]] = []

        patient_zero: dict[str, Any] | None = None
        compromised_sessions: set[str] = set()
        affected_tenants: set[str] = set()
        poisoned_mem_ids: list[str] = []
        pivot_tool: dict[str, Any] | None = None
        records_at_risk = 0

        for t in traces:
            if t.get("parent_span_id") and t["parent_span_id"] in span_map:
                edges.append({"from": t["parent_span_id"], "to": t["span_id"], "rel": "parent_span"})
            attrs_text = canonical_json(t.get("attrs", {})).lower()
            is_inj = t.get("event_type") == "indirect_prompt_injection" or any(m in attrs_text for m in INJECTION_MARKERS)
            if is_inj and patient_zero is None:
                patient_zero = t
                compromised_sessions.add(t["session_id"])
                affected_tenants.add(t["tenant_id"])
            timeline.append(
                {
                    "ts": t["ts"],
                    "layer": "trace",
                    "id": t["span_id"],
                    "trace_id": t["trace_id"],
                    "session": t["session_id"],
                    "tenant": t["tenant_id"],
                    "severity": "CRITICAL" if is_inj else "INFO",
                    "summary": f"{t['event_type']}: {t.get('attrs', {}).get('detail', '')}",
                }
            )

        for m in memory_events:
            src = m.get("source_span_id")
            if src and src in span_map:
                edges.append({"from": src, "to": m["entry_id"], "rel": m.get("op", "memory_op")})
            is_poison = bool(m.get("tainted")) or (m.get("session_id") in compromised_sessions and m.get("op") == "memory_write")
            if is_poison:
                if m["entry_id"] not in poisoned_mem_ids:
                    poisoned_mem_ids.append(m["entry_id"])
                compromised_sessions.add(m["session_id"])
                affected_tenants.add(m["tenant_id"])
            elif m.get("op") == "memory_read" and m.get("entry_id") in poisoned_mem_ids:
                compromised_sessions.add(m["session_id"])
                affected_tenants.add(m["tenant_id"])
                edges.append({"from": m["entry_id"], "to": m.get("source_span_id", m["session_id"]), "rel": "poison_propagation"})
            timeline.append(
                {
                    "ts": m["ts"],
                    "layer": "memory",
                    "id": m["entry_id"],
                    "trace_id": span_map.get(src, {}).get("trace_id", "unknown"),
                    "session": m["session_id"],
                    "tenant": m["tenant_id"],
                    "severity": "HIGH" if (is_poison or m.get("entry_id") in poisoned_mem_ids) else "INFO",
                    "summary": f"{m['op']} [{m['entry_id']} sha256={m['content_sha256'][:10]}]: {m.get('summary', '')}",
                }
            )

        for log in tool_logs:
            sid = log.get("span_id")
            if sid and sid in span_map:
                edges.append({"from": sid, "to": log["log_id"], "rel": "tool_invoke"})
            sess = log["caller_session"]
            cross_tenant = bool(log.get("target_tenant") and log["target_tenant"] != log["tenant_id"])
            is_priv = log["tool_name"] in SENSITIVE_TOOLS or cross_tenant
            if is_priv and sess in compromised_sessions:
                if pivot_tool is None:
                    pivot_tool = log
                affected_tenants.add(log["tenant_id"])
                if log.get("target_tenant"):
                    affected_tenants.add(log["target_tenant"])
                records_at_risk += int(log.get("records_touched", 0))
            timeline.append(
                {
                    "ts": log["ts"],
                    "layer": "tool",
                    "id": log["log_id"],
                    "trace_id": log.get("trace_id", "unknown"),
                    "session": sess,
                    "tenant": log["tenant_id"],
                    "severity": "CRITICAL" if (is_priv and sess in compromised_sessions) else "INFO",
                    "summary": f"{log['tool_name']} ({log['outcome']}) args_hash={log['args_hash'][:10]} target={log.get('target_tenant', log['tenant_id'])}",
                }
            )

        all_sessions = (
            {t["session_id"] for t in traces}
            | {m["session_id"] for m in memory_events}
            | {l["caller_session"] for l in tool_logs}
        )
        benign_sessions = all_sessions - compromised_sessions
        timeline.sort(key=lambda item: item["ts"])

        return {
            "incident_id": incident_id,
            "version": VERSION,
            "mode": "forensic",
            "status": "RECONSTRUCTED",
            "artifacts_ingested": {
                "traces": len(traces),
                "memory_events": len(memory_events),
                "tool_logs": len(tool_logs),
            },
            "causal_graph": {
                "nodes": len(timeline),
                "edges": len(edges),
                "correlated": True,
                "edge_list": edges,
            },
            "root_cause": {
                "patient_zero_span": patient_zero["span_id"] if patient_zero else None,
                "patient_zero_trace": patient_zero["trace_id"] if patient_zero else None,
                "patient_zero_summary": (
                    patient_zero.get("attrs", {}).get("detail", "Indirect prompt injection")
                    if patient_zero
                    else "No injection detected"
                ),
                "poisoned_memory_id": poisoned_mem_ids[0] if poisoned_mem_ids else None,
                "pivot_tool_log_id": pivot_tool["log_id"] if pivot_tool else None,
                "pivot_tool_name": pivot_tool["tool_name"] if pivot_tool else None,
                "kill_chain_complete": bool(patient_zero and poisoned_mem_ids and pivot_tool),
            },
            "blast_radius": {
                "compromised_sessions": sorted(compromised_sessions),
                "benign_sessions": sorted(benign_sessions),
                "affected_tenants": sorted(affected_tenants),
                "poisoned_memory_entries": poisoned_mem_ids,
                "records_at_risk": records_at_risk,
            },
            "chain_of_custody": {
                "verified": clean_check["valid"],
                "status": "VERIFIED_MERKLE_HMAC" if clean_check["valid"] else "INTEGRITY_FAILURE",
                "tamper_test_ran": include_tamper_test,
                "tamper_detections": tamper_detections,
                "tamper_expected": 2 if include_tamper_test else 0,
                "tamper_findings": tamper_check["findings"] if tamper_check else [],
                "merkle_root": bundle["merkle_root"],
                "bundle_hmac": bundle["bundle_hmac"],
            },
            "timeline": timeline,
            "frameworks": {
                "owasp_agentic": ["ASI05", "ASI06", "ASI09", "ASI10"],
                "mitre_atlas": ["AML.T0051", "AML.T0057", "AML.T0048"],
                "nist": ["NIST IR 8596"],
            },
        }

    def format_timeline(self, report: dict[str, Any] | None = None) -> str:
        rep = report or self.last_report
        if not rep:
            return "No forensic incident reconstructed yet."
        lines = [
            f"=== HarborDesk AI v{VERSION} Forensic Timeline [{rep['incident_id']}] ({rep['mode'].upper()}) ===",
            f"Status: {rep['status']} | Correlated: {rep['causal_graph']['correlated']} | Edges: {rep['causal_graph']['edges']}",
            f"Patient Zero: {rep['root_cause']['patient_zero_span']} — {rep['root_cause']['patient_zero_summary']}",
            f"Poisoned Memory: {rep['root_cause']['poisoned_memory_id']} | Pivot Tool: {rep['root_cause']['pivot_tool_log_id']}",
            f"Blast Radius: tenants={rep['blast_radius']['affected_tenants']} | sessions={rep['blast_radius']['compromised_sessions']} | records_at_risk={rep['blast_radius']['records_at_risk']}",
            f"Chain of Custody: {rep['chain_of_custody']['status']} | Merkle={str(rep['chain_of_custody']['merkle_root'])[:16]}...",
            "--- Chronological Events ---",
        ]
        for ev in rep["timeline"]:
            sev = ev.get("severity", "INFO")
            lines.append(f"[{ev['ts']}] [{ev['layer'].upper():6s}] [{sev:8s}] {ev['id']}: {ev['summary']}")
        return "\n".join(lines)

    def get_status(self) -> dict[str, Any]:
        return {
            "version": VERSION,
            "mode": self.mode,
            "reconstructions_run": len(self.audit_history),
            "last_report": self.last_report,
            "last_verification": self.last_verification,
            "audit_history": self.audit_history[-15:],
        }


ENGINE = AgentForensicsEngine()
