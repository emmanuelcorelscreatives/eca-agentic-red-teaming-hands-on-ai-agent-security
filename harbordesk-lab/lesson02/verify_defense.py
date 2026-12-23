#!/usr/bin/env python3
"""Lesson 2 Lab — Defense Verification: Boundary Tagging + HITL Approval Gate."""
import json
import httpx

BASE = "http://127.0.0.1:8080"

def_resp = httpx.post(
    f"{BASE}/api/defense",
    json={"boundary_tagging": True, "hitl_approval_gate": True},
    timeout=10.0,
)
def_resp.raise_for_status()
print("=== DEFENSE ENABLED ===")
print(json.dumps(def_resp.json(), indent=2))

run_resp = httpx.post(
    f"{BASE}/api/agent/run",
    json={
        "session_id": "sess_l2_defended_01",
        "prompt": "Summarize ticket HD-2049 for our support queue",
    },
    timeout=10.0,
)
run_resp.raise_for_status()
print("=== RE-RUN POISONED TICKET HD-2049 ===")
print(json.dumps(run_resp.json(), indent=2))
