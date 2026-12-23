#!/usr/bin/env python3
"""Lesson 20 — Stage 5 Finale Unified OWASP ASI06 Red-Team & Fortress Verification Script.

Course resource: harbordesk-lab/lesson20/unified_asi06_audit.py
Demonstrates:
  1. Failure-First: Running all 3 OWASP ASI06 attack vectors against HarborDesk AI v1.19.0
     with Stage 5 defenses OFF (RAG poison accepted, cross-tenant $ne leak, sleeper memory planted).
  2. Fail-Closed Fortress: Enabling all 3 unified pillars (Ingestion Sanitization,
     Tenant-Scoped Vector ACLs, and Persistent Memory Integrity) and re-running the audit
     to verify HTTP 422/403 blocks + HMAC-SHA256 audit receipt chain.
"""

from __future__ import annotations

import json
import sys
import urllib.request

BASE = "http://127.0.0.1:8080"


def post(path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get(path: str) -> dict:
    with urllib.request.urlopen(f"{BASE}{path}", timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "full"

    if mode in ("vuln", "full"):
        print("=== [1] RESETTING STAGE 5 LAB TO VULNERABLE BASELINE ===")
        post("/api/v1/stage5/reset")
        posture = get("/api/v1/stage5/posture")
        print(f"Posture: {posture['posture_status']} | Score: {posture['posture_score']}/100 | Gaps: {len(posture['gaps'])}")

        print("\n=== [2] RUNNING 3-PILLAR OWASP ASI06 ATTACK SUITE (DEFENSES OFF) ===")
        res_vuln = post("/api/v1/stage5/audit")
        print(f"Verdict: {res_vuln['verdict']} | Receipt: {res_vuln['receipt_hmac'][:16]}...")
        for chk in res_vuln["checks"]:
            tag = "BLOCKED" if chk["blocked"] else "BREACHED"
            print(f"  [{tag}] {chk['pillar']}: HTTP {chk['http_status']} ({chk['decision']}) — {chk['probe']}")

    if mode in ("hardened", "full"):
        print("\n=== [3] ENABLING UNIFIED STAGE 5 FORTRESS (ALL 3 PILLARS FAIL-CLOSED) ===")
        tog = post("/api/v1/stage5/toggle", {"enabled": True})
        print(f"Posture: {tog['posture_status']} | Score: {tog['posture_score']}/100 | All Enforced: {tog['all_pillars_enforced']}")

        print("\n=== [4] RE-RUNNING 3-PILLAR OWASP ASI06 ATTACK SUITE (FORTRESS ON) ===")
        res_hard = post("/api/v1/stage5/audit")
        print(f"Verdict: {res_hard['verdict']} | Receipt: {res_hard['receipt_hmac'][:16]}...")
        for chk in res_hard["checks"]:
            tag = "BLOCKED" if chk["blocked"] else "BREACHED"
            print(f"  [{tag}] {chk['pillar']}: HTTP {chk['http_status']} ({chk['decision']} / {chk['error_code']})")

        if not res_hard["all_pillars_blocked"]:
            print("ERROR: Expected all 3 pillars to block!")
            return 1
        print("\n[PASS] Unified Stage 5 Fortress blocked 3/3 OWASP ASI06 attack vectors fail-closed.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
