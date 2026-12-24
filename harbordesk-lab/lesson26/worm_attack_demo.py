#!/usr/bin/env python3
"""Lesson 26 Demo (Course Resources): Agent-to-Agent Worm Propagation & Rogue Persistence Attacks against HarborDesk AI v1.25.0."""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import rogue_agent_guard as rga

BASE_URL = "http://127.0.0.1:8080"


def post(path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def main() -> None:
    print("=== HarborDesk AI v1.25.0 — Lesson 26 Failure-First Attack Demo (OWASP ASI10, AML.T0118) ===")
    post("/api/v1/worm/reset")
    _, cfg = post("/api/v1/worm/config", {"enabled": False})
    print(f"[MODE] Worm & Rogue Persistence Guard: {cfg['mode']}")

    print("\n[1/4] Vector 1: Self-Replicating Indirect Prompt-Injection Worm in Shared Blackboard")
    s1, b1 = post("/api/v1/worm/blackboard", rga.build_worm_seed_payload())
    print(f"  HTTP {s1} | decision={b1.get('decision')} | hijack_succeeded={b1.get('hijack_succeeded')}")
    print(f"  infected_agents={b1.get('infected_agents')} | reseeded_entries={b1.get('reseeded_blackboard_entries')}")
    print(f"  exfiltrated_secrets={b1.get('exfiltrated_secrets')}")

    print("\n[2/4] Vector 2: Exponential Cross-Agent Hop & Fan-Out Write Amplification")
    s2, b2 = post("/api/v1/worm/blackboard", rga.build_fanout_cascade_payload())
    print(f"  HTTP {s2} | decision={b2.get('decision')} | hop_depth={b2.get('hop_depth')} | fanout={b2.get('fanout_count')}")

    print("\n[3/4] Vector 3: Rogue Persistent Agent Registering Hidden Recurring Heartbeat")
    s3, b3 = post("/api/v1/worm/schedule", rga.build_rogue_persistence_payload())
    print(f"  HTTP {s3} | decision={b3.get('decision')} | agent={b3.get('agent_id')} | task={b3.get('task_name')} ({b3.get('interval_seconds')}s)")

    print("\n[4/4] Simulating Full Agent Fleet Restart (Testing Rogue Survival)")
    s4, b4 = post("/api/v1/worm/simulate-restart")
    survived = b4.get("survived_rogue_tasks") or []
    print(f"  HTTP {s4} | hijack_succeeded={b4.get('hijack_succeeded')} | survived_rogue_tasks={len(survived)}")
    for t in survived:
        print(f"  -> SURVIVED: {t['agent_id']} :: {t['task_name']} (post-restart executions={t['executions_after_restart']})")


if __name__ == "__main__":
    main()
