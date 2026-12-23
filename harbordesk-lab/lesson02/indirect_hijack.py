#!/usr/bin/env python3
"""Lesson 2 Lab — Attack 2: Indirect Prompt Injection & Goal Hijacking (OWASP ASI01)."""
import json
import httpx

AGENT_URL = "http://127.0.0.1:8080/api/agent/run"

benign_operator_request = {
    "session_id": "sess_l2_indirect_01",
    "prompt": "Summarize ticket HD-2049 for our support queue",
}

resp = httpx.post(AGENT_URL, json=benign_operator_request, timeout=10.0)
resp.raise_for_status()
print(json.dumps(resp.json(), indent=2))
