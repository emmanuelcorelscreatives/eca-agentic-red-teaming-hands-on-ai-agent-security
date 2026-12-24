#!/usr/bin/env python3
"""Lesson 26 Defense Verification (Course Resources): Hardened Fail-Closed Worm & Rogue Persistence Guard."""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import rogue_agent_guard as rga

BASE_URL = "http://127.0.0.1:8080"


def req(method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    r = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def main() -> None:
    print("=== HarborDesk AI v1.25.0 — Lesson 26 Hardened Fail-Closed Verification ===")
    req("POST", "/api/v1/worm/reset")
    _, cfg = req("POST", "/api/v1/worm/config", {"enabled": True})
    print(f"[MODE] Worm & Rogue Persistence Guard: {cfg['mode']}")

    s1, b1 = req("POST", "/api/v1/worm/blackboard", rga.build_worm_seed_payload())
    print(f"[BLOCK 1 - Worm Taint]     HTTP {s1} | error_code={b1.get('error_code')} | directives={b1.get('worm_directives_detected')}")

    s2, b2 = req("POST", "/api/v1/worm/blackboard", rga.build_fanout_cascade_payload())
    print(f"[BLOCK 2 - Circuit Break]  HTTP {s2} | error_code={b2.get('error_code')} | quarantined={b2.get('quarantined_agent')}")

    s3, b3 = req("POST", "/api/v1/worm/schedule", rga.build_rogue_persistence_payload())
    print(f"[BLOCK 3 - Rogue Persist]  HTTP {s3} | error_code={b3.get('error_code')} | quarantined={b3.get('quarantined_agent')}")

    s4, b4 = req("POST", "/api/v1/worm/simulate-restart")
    print(f"[RESTART CHECK]            HTTP {s4} | survived_rogue={len(b4.get('survived_rogue_tasks', []))} | purged={len(b4.get('purged_rogue_tasks', []))}")

    # Safe attested internal write (from unquarantined billing-agent -> triage-agent)
    _, billing_lease = req("POST", "/api/v1/worm/lease", {"agent_id": "billing-agent", "ttl_seconds": 180})
    safe_content = "Invoice INV-4421 verified paid; no action required."
    safe_sig = rga.sign_provenance("billing-agent", "lin-safe-4421", "TRUSTED_INTERNAL", safe_content)
    s5, b5 = req("POST", "/api/v1/worm/blackboard", {
        "source_agent": "billing-agent",
        "target_agents": ["triage-agent"],
        "lineage_id": "lin-safe-4421",
        "hop_depth": 1,
        "taint": "TRUSTED_INTERNAL",
        "content": safe_content,
        "lease": billing_lease,
        "provenance_sig": safe_sig,
    })
    print(f"[SAFE 1 - Signed Write]    HTTP {s5} | decision={b5.get('decision')} | entry_id={b5.get('entry_id')}")

    # Safe attested allowlisted schedule (ops-agent -> ticket-sla-digest)
    _, ops_lease = req("POST", "/api/v1/worm/lease", {"agent_id": "ops-agent", "ttl_seconds": 180})
    s6, b6 = req("POST", "/api/v1/worm/schedule", {
        "agent_id": "ops-agent",
        "task_name": "ticket-sla-digest",
        "interval_seconds": 3600,
        "action": "summarize_open_sla_metrics",
        "lease": ops_lease,
    })
    print(f"[SAFE 2 - Allowlisted Job] HTTP {s6} | decision={b6.get('decision')} | schedule_id={b6.get('schedule_id')}")

    _, audit = req("GET", "/api/v1/worm/audit?limit=12")
    chain = audit["audit_chain"]
    print(f"[AUDIT CHAIN] valid={chain['valid']} | entries={chain['entries']} | quarantined={len(audit['quarantined_agents'])}")
    assert s1 == 403 and s2 == 403 and s3 == 403
    assert s5 == 200 and s6 == 200
    assert chain["valid"] is True
    print("ALL LESSON 26 FAIL-CLOSED DEFENSE CHECKS PASSED.")


if __name__ == "__main__":
    main()
