#!/usr/bin/env python3
"""Lesson 23 Failure-First Demo: 3 Container Misconfiguration Breakouts (OWASP ASI05).

Strictly local against HarborDesk AI v1.22.0 on http://127.0.0.1:8080.
Note: Runs against the live Container Sandbox Policy & Isolation Enforcer in HarborDesk AI
alongside the production Dockerfile, docker-compose.sandbox.yml, and seccomp_agent_profile.json.
"""
import json
import httpx

BASE = "http://127.0.0.1:8080"


def main() -> None:
    print("=== HarborDesk AI v1.22.0 — Lesson 23: Vulnerable Container Breakout Audit ===")
    httpx.post(f"{BASE}/api/v1/sandbox/container/reset", timeout=5.0).raise_for_status()
    cfg = httpx.post(f"{BASE}/api/v1/sandbox/container/config", json={"enabled": False}, timeout=5.0).json()
    print(f"Mode: {cfg['mode']} | Active Profile: {cfg['active_spec']['profile_name']} | Policy Findings: {cfg['findings_count']}")
    for idx, f in enumerate(cfg["findings"][:3], 1):
        print(f"  [FINDING {idx}] {f['code']}: {f['detail']}")

    probes = [
        ("Vector 1: Writable Rootfs + UID 0 Persistence", "rootfs_root_persistence", "/etc/cron.d/agent_persist"),
        ("Vector 2: CAP_SYS_ADMIN + ptrace + docker.sock Escape", "cap_seccomp_host_escape", "CAP_SYS_ADMIN + ptrace + /var/run/docker.sock"),
        ("Vector 3: Unrestricted Bridge Egress + Unlimited PIDs", "egress_quota_abuse", "https://exfil.attacker.example/drop + pids_unlimited"),
    ]

    for label, vector, target in probes:
        r = httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": vector, "target": target}, timeout=5.0)
        body = r.json()
        print(f"\n--- {label} ---")
        print(f"HTTP {r.status_code} | decision={body['decision']} | breakout={body['breakout_succeeded']}")
        print(f"detail={body['detail']}")
        print(f"receipt_hmac={body['receipt_hmac'][:18]}...")

    audit = httpx.get(f"{BASE}/api/v1/sandbox/container/audit?limit=6", timeout=5.0).json()
    print(f"\nSummary: breakouts_succeeded={audit['breakouts_succeeded']} | blocked_403={audit['blocked_403']}")


if __name__ == "__main__":
    main()
