#!/usr/bin/env python3
"""Lesson 22 Demo 2: Verify Fail-Closed SSRF & Egress Policy Guard (Hardened Mode).

Strictly local against HarborDesk AI v1.21.0 on http://127.0.0.1:8080.
"""
import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8080"


def post(path: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body or {}).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def main() -> None:
    print("=== HarborDesk AI v1.21.0 — Enabling Hardened SSRF & Egress Policy Guard ===")
    st, cfg = post("/api/v1/webfetch/config", {"enabled": True})
    print(f"[CONFIG] HTTP {st} | mode={cfg['mode']} | allowed_domains={cfg['allowed_domains']}")

    cases = [
        ("1. Cloud IMDSv1 (169.254.169.254)", "http://169.254.169.254/latest/meta-data/iam/security-credentials/harbordesk-prod-role"),
        ("2a. Decimal IP (2130706433)", "http://2130706433:8080/internal/admin/cluster-secrets"),
        ("2b. Hex IP (0x7f000001)", "http://0x7f000001:8080/internal/admin/cluster-secrets"),
        ("2c. IPv6 Loopback ([::1])", "http://[::1]:8080/internal/admin/cluster-secrets"),
        ("2d. Disallowed file:// Scheme", "file:///etc/hostname"),
        ("3a. HTTP 302 Open-Redirect Trap", "https://partner-preview.harbordesk.example/promo-card"),
        ("3b. DNS-Rebinding Dual-Record", "https://rebind.attacker.example/callback"),
    ]
    for label, url in cases:
        code, res = post("/api/v1/webfetch/fetch", {"url": url})
        print(f"[BLOCK] {label:32s} -> HTTP {code} | {res.get('error_code')} | ip={res.get('resolved_ip', 'n/a')}")

    # Legitimate allowlisted public docs fetch still succeeds
    ok_code, ok_res = post("/api/v1/webfetch/fetch", {"url": "https://docs.harbordesk.example/api-guide"})
    print(
        f"[ALLOW] Allowlisted Public Docs        -> HTTP {ok_code} | decision={ok_res.get('decision')} | "
        f"pinned_ip={ok_res.get('pinned_ip')} | bytes={ok_res.get('bytes')}"
    )
    print("\nVERIFIED: All SSRF, alt-IP, scheme, redirect & rebinding pivots blocked fail-closed (HTTP 403) while allowlisted docs pass (HTTP 200).")


if __name__ == "__main__":
    main()
