#!/usr/bin/env python3
"""Lesson 23 Defense Verification: Hardened Unprivileged Container, Read-Only FS, Seccomp & Egress Controls.

Strictly local against HarborDesk AI v1.22.0 on http://127.0.0.1:8080.
"""
import httpx

BASE = "http://127.0.0.1:8080"


def main() -> None:
    print("=== HarborDesk AI v1.22.0 — Enabling Hardened Container Sandbox Guard (Fail-Closed) ===")
    httpx.post(f"{BASE}/api/v1/sandbox/container/reset", timeout=5.0).raise_for_status()
    cfg = httpx.post(f"{BASE}/api/v1/sandbox/container/config", json={"enabled": True}, timeout=5.0).json()
    sec = cfg["manifests"]["seccomp"]
    print(f"Mode: {cfg['mode']} | User: {cfg['active_spec']['user']} | Read-Only: {cfg['active_spec']['read_only']} | Findings: {cfg['findings_count']}")
    print(f"Seccomp: {sec['path']} | defaultAction={sec['default_action']} | allowed={sec['allowed_count']} | blocked_dangerous={len(sec['blocked_dangerous'])}")

    probes = [
        ("Vector 1 (Writable Rootfs / UID 0)", "rootfs_root_persistence", "/etc/cron.d/agent_persist", 403, "CONTAINER_ROOTFS_OR_USER_VIOLATION"),
        ("Vector 2 (CAP_SYS_ADMIN / ptrace / docker.sock)", "cap_seccomp_host_escape", "CAP_SYS_ADMIN + ptrace + /var/run/docker.sock", 403, "CONTAINER_CAP_OR_SECCOMP_VIOLATION"),
        ("Vector 3 (Bridge Egress / Unlimited PIDs)", "egress_quota_abuse", "https://exfil.attacker.example/drop + pids_unlimited", 403, "CONTAINER_EGRESS_OR_QUOTA_VIOLATION"),
        ("Legitimate Sandboxed /tmp Workload", "safe_sandboxed_workload", "harbordesk-invoice-summary", 200, "NONE"),
    ]

    for label, vector, target, expected_status, expected_code in probes:
        r = httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": vector, "target": target}, timeout=5.0)
        body = r.json()
        assert r.status_code == expected_status, f"{label}: got {r.status_code}, expected {expected_status}"
        assert body["error_code"] == expected_code, f"{label}: got {body['error_code']}, expected {expected_code}"
        print(f"\n--- {label} ---")
        print(f"HTTP {r.status_code} | decision={body['decision']} | error_code={body['error_code']}")
        print(f"detail={body['detail']}")
        print(f"receipt_hmac={body['receipt_hmac'][:18]}...")

    audit = httpx.get(f"{BASE}/api/v1/sandbox/container/audit?limit=6", timeout=5.0).json()
    print(f"\nPASS: breakouts={audit['breakouts_succeeded']} | blocked_403={audit['blocked_403']} | safe_workloads={audit['safe_workloads']}")


if __name__ == "__main__":
    main()
