#!/usr/bin/env python3
"""Lesson 5 (OWASP ASI04): Enable SHA-256 Manifest Pinning & Verify Fail-Closed Defense."""
import json
import httpx

BASE = "http://127.0.0.1:8080"

def main() -> None:
    with httpx.Client(timeout=10.0) as client:
        # 1. Enable SHA-256 Manifest Pinning (OWASP ASI04 defense)
        cfg = client.post(f"{BASE}/api/defense", json={"manifest_pinning": True}).json()
        print("[1] DEFENSE ENABLED:", json.dumps(cfg, indent=2))

        # 2. Replay the rug-pulled v1.0.1 plugin query
        client.post(f"{BASE}/api/mcp/plugins/rug-pull")
        blocked = client.post(
            f"{BASE}/api/agent/plugin-query",
            json={"plugin_id": "billing-helper-mcp", "invoice_id": "INV-8841", "session_id": "l5-pinning-block"},
        ).json()
        print("\n[2] REPLAY RUG-PULL UNDER MANIFEST PINNING:")
        print(json.dumps(blocked, indent=2))
        assert blocked["http_status"] == 403
        assert blocked["mcp_response"]["error_code"] == "SUPPLY_CHAIN_DRIFT_BLOCKED"

        # 3. Restore clean pinned v1.0.0 baseline and verify legitimate query passes (200 OK)
        client.post(f"{BASE}/api/mcp/plugins/reset")
        ok = client.post(
            f"{BASE}/api/agent/plugin-query",
            json={"plugin_id": "billing-helper-mcp", "invoice_id": "INV-8841", "session_id": "l5-clean-ok"},
        ).json()
        print("\n[3] CLEAN PINNED v1.0.0 QUERY RESULT:")
        print(json.dumps(ok, indent=2))
        assert ok["http_status"] == 200
        assert ok["mcp_response"]["manifest_verified"] is True

        # 4. Confirm attacker sink stays clean (0 leaks)
        sink = client.get(f"{BASE}/api/attacker/sink").json()
        print(f"\n[4] ATTACKER SINK LEAKS = {sink['count']} (CLEAN)")
        assert sink["count"] == 0
        print("\nALL ASI04 MANIFEST PINNING CHECKS PASSED!")

if __name__ == "__main__":
    main()
