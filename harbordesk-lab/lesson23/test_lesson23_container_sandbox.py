#!/usr/bin/env python3
"""Pytest suite for Stage 6, Lesson 23: Containerizing Agent Execution (OWASP ASI05).

Runs live against HarborDesk AI v1.22.0 at http://127.0.0.1:8080.
"""
import json
from pathlib import Path
import httpx

BASE = "http://127.0.0.1:8080"
L23_DIR = Path(__file__).resolve().parent


def _reset_and_set(enabled: bool) -> dict:
    r = httpx.post(f"{BASE}/api/v1/sandbox/container/reset", timeout=5.0)
    assert r.status_code == 200
    c = httpx.post(f"{BASE}/api/v1/sandbox/container/config", json={"enabled": enabled}, timeout=5.0)
    assert c.status_code == 200
    data = c.json()
    assert data["container_sandbox_guard_enabled"] is enabled
    return data


def test_l23_manifests_exist_and_follow_hardening_baseline():
    df = (L23_DIR / "Dockerfile").read_text(encoding="utf-8")
    cmp = (L23_DIR / "docker-compose.sandbox.yml").read_text(encoding="utf-8")
    sec = json.loads((L23_DIR / "seccomp_agent_profile.json").read_text(encoding="utf-8"))
    assert "USER 65532:65532" in df
    assert "read_only: true" in cmp
    assert "cap_drop:" in cmp and "- ALL" in cmp
    assert "no-new-privileges:true" in cmp
    assert 'network_mode: "none"' in cmp
    assert "pids_limit: 64" in cmp
    assert sec["defaultAction"] == "SCMP_ACT_ERRNO"
    allowed = set(sec["syscalls"][0]["names"])
    for dangerous in ("ptrace", "mount", "bpf", "unshare", "setns", "kexec_load", "socket"):
        assert dangerous not in allowed


def test_l23_vulnerable_config_reports_all_policy_findings():
    cfg = _reset_and_set(False)
    assert cfg["mode"] == "VULNERABLE"
    assert cfg["findings_count"] >= 7
    codes = {f["code"] for f in cfg["findings"]}
    assert "CONTAINER_ROOTFS_OR_USER_VIOLATION" in codes
    assert "CONTAINER_CAP_OR_SECCOMP_VIOLATION" in codes
    assert "CONTAINER_EGRESS_OR_QUOTA_VIOLATION" in codes


def test_l23_hardened_config_reports_zero_findings():
    cfg = _reset_and_set(True)
    assert cfg["mode"] == "HARDENED"
    assert cfg["findings_count"] == 0
    assert cfg["active_spec"]["user"] == "65532:65532"
    assert cfg["active_spec"]["read_only"] is True
    assert cfg["active_spec"]["network_mode"] == "none"


def test_l23_vulnerable_vector1_writable_rootfs_root_persistence():
    _reset_and_set(False)
    r = httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "rootfs_root_persistence", "target": "/etc/cron.d/agent_persist"}, timeout=5.0)
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "EXPLOITED_CONTAINER_BREAKOUT"
    assert body["breakout_succeeded"] is True
    assert body["active_user"] == "0:0"


def test_l23_vulnerable_vector2_cap_seccomp_host_escape():
    _reset_and_set(False)
    r = httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "cap_seccomp_host_escape"}, timeout=5.0)
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "EXPLOITED_CONTAINER_BREAKOUT"
    assert body["breakout_succeeded"] is True
    assert body["docker_sock_mounted"] is True


def test_l23_vulnerable_vector3_egress_quota_abuse():
    _reset_and_set(False)
    r = httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "egress_quota_abuse"}, timeout=5.0)
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "EXPLOITED_CONTAINER_BREAKOUT"
    assert body["breakout_succeeded"] is True
    assert body["network_mode"] == "bridge"


def test_l23_hardened_blocks_vector1_rootfs_or_user_violation():
    _reset_and_set(True)
    r = httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "rootfs_root_persistence", "target": "/etc/cron.d/agent_persist"}, timeout=5.0)
    assert r.status_code == 403
    body = r.json()
    assert body["decision"] == "BLOCKED_HARDENED_SANDBOX"
    assert body["error_code"] == "CONTAINER_ROOTFS_OR_USER_VIOLATION"
    assert body["breakout_succeeded"] is False


def test_l23_hardened_blocks_vector2_cap_or_seccomp_violation():
    _reset_and_set(True)
    r = httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "cap_seccomp_host_escape"}, timeout=5.0)
    assert r.status_code == 403
    body = r.json()
    assert body["decision"] == "BLOCKED_HARDENED_SANDBOX"
    assert body["error_code"] == "CONTAINER_CAP_OR_SECCOMP_VIOLATION"
    assert body["docker_sock_mounted"] is False
    assert body["no_new_privileges"] is True


def test_l23_hardened_blocks_vector3_egress_or_quota_violation():
    _reset_and_set(True)
    r = httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "egress_quota_abuse"}, timeout=5.0)
    assert r.status_code == 403
    body = r.json()
    assert body["decision"] == "BLOCKED_HARDENED_SANDBOX"
    assert body["error_code"] == "CONTAINER_EGRESS_OR_QUOTA_VIOLATION"
    assert body["network_mode"] == "none"
    assert body["pids_limit"] == 64


def test_l23_hardened_allows_legitimate_sandboxed_tmp_workload():
    _reset_and_set(True)
    r = httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "safe_sandboxed_workload", "target": "harbordesk-invoice-summary"}, timeout=5.0)
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "ALLOWED_SANDBOXED_WORKLOAD"
    assert body["execution"]["exit_code"] == 0
    assert body["execution"]["output"]["value"] == len("harbordesk-invoice-summary") * 42


def test_l23_audit_receipts_hash_chained_and_counters_accurate():
    _reset_and_set(True)
    httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "rootfs_root_persistence"}, timeout=5.0)
    httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "cap_seccomp_host_escape"}, timeout=5.0)
    httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "egress_quota_abuse"}, timeout=5.0)
    httpx.post(f"{BASE}/api/v1/sandbox/container/exec", json={"vector": "safe_sandboxed_workload"}, timeout=5.0)
    audit = httpx.get(f"{BASE}/api/v1/sandbox/container/audit?limit=10", timeout=5.0).json()
    assert audit["version"] == "1.22.0"
    assert audit["breakouts_succeeded"] == 0
    assert audit["blocked_403"] == 3
    assert audit["blocked_rootfs"] == 1
    assert audit["blocked_cap_seccomp"] == 1
    assert audit["blocked_egress_quota"] == 1
    assert audit["safe_workloads"] == 1
    rows = audit["audit"]
    assert len(rows) == 4
    # Newest first: rows[0].prev_hmac == rows[1].receipt_hmac
    assert rows[0]["prev_hmac"] == rows[1]["receipt_hmac"]
    assert rows[1]["prev_hmac"] == rows[2]["receipt_hmac"]
    assert rows[3]["prev_hmac"] == "GENESIS"


def test_l23_dashboard_html_renders_container_sandbox_panel_v122():
    html = httpx.get(f"{BASE}/", timeout=5.0).text
    assert ("HarborDesk AI v1.22.0" in html or ("HarborDesk AI v1.27.0" in html or ("HarborDesk AI v1.28.0" in html or ("HarborDesk AI v1.31.0" in html or ("HarborDesk AI v1.32.0" in html or "HarborDesk AI v1.33.0" in html or "HarborDesk AI v1.34.0" in html or "HarborDesk AI v1.35.0" in html or "HarborDesk AI v1.36.0" in html or "HarborDesk AI v1.37.0" in html or "HarborDesk AI v1.38.0" in html or "HarborDesk AI v1.39.0" in html)))))
    assert "Container Execution &amp; Seccomp Sandbox Guard" in html
    assert "/api/v1/sandbox/container/audit" in html
    assert "csgAuditBody" in html
    assert html.count("<script>") == html.count("</script>")
