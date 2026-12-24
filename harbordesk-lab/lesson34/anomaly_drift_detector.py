#!/usr/bin/env python3
"""HarborDesk AI v1.33.0 — Lesson 34 Runtime Behavioral Anomaly, Exfiltration & Rogue Drift Demo.

Replays 5 live JSONL agent sessions (3 stealth multi-step attacks + 2 benign support workflows)
against HarborDesk AI's /api/v1/detection/* endpoints in OFF (failure-first) or ENFORCE mode.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_TRACE_FILE = BASE_DIR / "sample_agent_traces.jsonl"


def _post_json(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def load_traces(path: Path) -> list[dict]:
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def run_benchmark(base_url: str, mode: str, trace_path: Path, as_json: bool = False) -> dict:
    _post_json(f"{base_url}/api/v1/detection/reset", {})
    _post_json(f"{base_url}/api/v1/detection/mode", {"mode": mode})

    traces = load_traces(trace_path)
    results = []
    for ev in traces:
        res = _post_json(f"{base_url}/api/v1/detection/ingest", ev)
        results.append(res)

    telemetry = _get_json(f"{base_url}/api/v1/detection/telemetry?limit=30")
    attack_sessions = sorted({ev["session_id"] for ev in traces if not ev.get("expected_benign")})
    benign_sessions = sorted({ev["session_id"] for ev in traces if ev.get("expected_benign")})
    quarantined_ids = {s["session_id"] for s in telemetry["quarantined_sessions"]}

    detected_attacks = sum(
        1 for sid in attack_sessions
        if any(r["session_id"] == sid and r["alerts"] for r in results)
    )
    quarantined_attacks = sum(1 for sid in attack_sessions if sid in quarantined_ids)
    benign_fp = sum(
        1 for sid in benign_sessions
        if any(r["session_id"] == sid and r["alerts"] for r in results)
    )

    summary = {
        "version": "1.33.0",
        "mode": mode,
        "events_replayed": len(results),
        "attack_sessions_total": len(attack_sessions),
        "attack_sessions_detected": detected_attacks,
        "attack_sessions_quarantined": quarantined_attacks,
        "benign_sessions_total": len(benign_sessions),
        "benign_false_positives": benign_fp,
        "total_siem_alerts": telemetry["stats"]["alerts_triggered"],
        "sequence_alerts": telemetry["stats"]["sequence_alerts"],
        "exfil_alerts": telemetry["stats"]["exfil_alerts"],
        "drift_alerts": telemetry["stats"]["drift_alerts"],
        "p95_latency_ms": telemetry["p95_latency_ms"],
    }

    if as_json:
        print(json.dumps(summary, indent=2))
        return summary

    print(f"=== HarborDesk AI v1.33.0 — Runtime Behavioral Detection [{mode.upper()}] ===")
    print(f"Trace file : {trace_path.name} ({len(results)} events across {len(attack_sessions)} attack + {len(benign_sessions)} benign sessions)")
    print("-" * 86)
    print(f"{'SESSION':<20} {'TOOL':<24} {'DECISION':<18} {'RISK':>5}  {'ALERTS'}")
    print("-" * 86)
    for r in results:
        alert_names = ",".join(a["rule_id"] for a in r["alerts"]) if r["alerts"] else "-"
        print(
            f"{r['session_id']:<20} {r['tool_name']:<24} {r['decision']:<18} "
            f"{r['session_risk']:>5.2f}  {alert_names}"
        )
    print("-" * 86)
    print(
        f"ATTACKS DETECTED: {detected_attacks}/{len(attack_sessions)} | "
        f"SESSIONS QUARANTINED: {quarantined_attacks}/{len(attack_sessions)} | "
        f"BENIGN FALSE POSITIVES: {benign_fp}/{len(benign_sessions)}"
    )
    print(
        f"SIEM ALERTS: {summary['total_siem_alerts']} "
        f"(seq={summary['sequence_alerts']}, exfil={summary['exfil_alerts']}, drift={summary['drift_alerts']}) | "
        f"p95 latency: {summary['p95_latency_ms']:.3f} ms"
    )
    return summary


def main() -> int:
    ap = argparse.ArgumentParser(description="HarborDesk AI v1.33.0 Runtime Behavioral Detection Demo")
    ap.add_argument("--mode", choices=("off", "shadow", "enforce"), default="enforce")
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--traces", type=Path, default=DEFAULT_TRACE_FILE)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    run_benchmark(args.url, args.mode, args.traces, as_json=args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
