#!/usr/bin/env python3
"""HarborDesk AI v1.22.0 — Container Sandbox Policy & Isolation Enforcer (OWASP ASI05).

Validates production container manifests (Dockerfile, docker-compose.sandbox.yml,
seccomp_agent_profile.json) and enforces fail-closed container isolation controls:
  1. Non-root UID 65532 + read-only rootfs + size-capped noexec/nosuid /tmp tmpfs
  2. cap_drop: ["ALL"] + no-new-privileges:true + strict seccomp syscall allowlist + zero docker.sock mounts
  3. network_mode: "none" (or strict egress allowlist proxy) + pids_limit/mem_limit/cpus cgroup caps
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import resource
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "harbordesk.db"
SIM_DIR = BASE_DIR / "data" / "container_lab_sim"
LESSON23_DIR = BASE_DIR / "lesson23"

DOCKERFILE_PATH = LESSON23_DIR / "Dockerfile"
COMPOSE_PATH = LESSON23_DIR / "docker-compose.sandbox.yml"
SECCOMP_PATH = LESSON23_DIR / "seccomp_agent_profile.json"

VERSION = "1.22.0"
HMAC_KEY = b"harbordesk-l23-container-sandbox-v1.22.0-audit-key"

DANGEROUS_SYSCALLS = {"ptrace", "mount", "umount2", "bpf", "kexec_load", "unshare", "setns", "reboot", "init_module", "socket"}
DANGEROUS_CAPABILITIES = {"CAP_SYS_ADMIN", "CAP_NET_RAW", "CAP_SYS_PTRACE", "CAP_DAC_OVERRIDE", "CAP_SYS_MODULE"}

VULNERABLE_CONTAINER_SPEC: dict[str, Any] = {
    "profile_name": "naive-root-container",
    "user": "0:0",
    "uid": 0,
    "read_only": False,
    "tmpfs": [],
    "cap_drop": [],
    "cap_add": ["CAP_SYS_ADMIN", "CAP_NET_RAW"],
    "no_new_privileges": False,
    "seccomp_profile": "unconfined",
    "docker_sock_mounted": True,
    "network_mode": "bridge",
    "pids_limit": 0,
    "mem_limit": "unlimited",
    "cpus": "unlimited",
}

HARDENED_CONTAINER_SPEC: dict[str, Any] = {
    "profile_name": "hardened-unprivileged-sandbox",
    "user": "65532:65532",
    "uid": 65532,
    "read_only": True,
    "tmpfs": ["/tmp:rw,noexec,nosuid,size=32m"],
    "cap_drop": ["ALL"],
    "cap_add": [],
    "no_new_privileges": True,
    "seccomp_profile": "lesson23/seccomp_agent_profile.json",
    "docker_sock_mounted": False,
    "network_mode": "none",
    "pids_limit": 64,
    "mem_limit": "256m",
    "cpus": "0.5",
}


def _conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def ensure_schema() -> None:
    with _conn() as c:
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS container_sandbox_state (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            )
            """
        )
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS container_sandbox_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                vector TEXT NOT NULL,
                mode TEXT NOT NULL,
                decision TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                error_code TEXT NOT NULL,
                breakout_succeeded INTEGER NOT NULL DEFAULT 0,
                detail TEXT NOT NULL,
                prev_hmac TEXT NOT NULL,
                receipt_hmac TEXT NOT NULL
            )
            """
        )
        c.execute(
            "INSERT OR IGNORE INTO container_sandbox_state (k, v) VALUES ('CONTAINER_SANDBOX_GUARD_ENABLED', '0')"
        )
        c.commit()


def is_enabled() -> bool:
    ensure_schema()
    with _conn() as c:
        row = c.execute(
            "SELECT v FROM container_sandbox_state WHERE k = 'CONTAINER_SANDBOX_GUARD_ENABLED'"
        ).fetchone()
        return bool(row and row["v"] == "1")


def set_enabled(enabled: bool) -> bool:
    ensure_schema()
    with _conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO container_sandbox_state (k, v) VALUES ('CONTAINER_SANDBOX_GUARD_ENABLED', ?)",
            ("1" if enabled else "0",),
        )
        c.commit()
    return enabled


def load_seccomp_summary() -> dict[str, Any]:
    if not SECCOMP_PATH.exists():
        return {"exists": False, "default_action": "missing", "allowed_count": 0, "blocked_dangerous": []}
    data = json.loads(SECCOMP_PATH.read_text(encoding="utf-8"))
    allowed: set[str] = set()
    for rule in data.get("syscalls", []):
        if rule.get("action") == "SCMP_ACT_ALLOW":
            allowed.update(rule.get("names", []))
    leaked_dangerous = sorted(DANGEROUS_SYSCALLS & allowed)
    blocked_dangerous = sorted(DANGEROUS_SYSCALLS - allowed)
    return {
        "exists": True,
        "path": str(SECCOMP_PATH.relative_to(BASE_DIR)),
        "default_action": data.get("defaultAction", ""),
        "allowed_count": len(allowed),
        "leaked_dangerous": leaked_dangerous,
        "blocked_dangerous": blocked_dangerous,
    }


def inspect_manifests() -> dict[str, Any]:
    seccomp = load_seccomp_summary()
    df_text = DOCKERFILE_PATH.read_text(encoding="utf-8") if DOCKERFILE_PATH.exists() else ""
    cmp_text = COMPOSE_PATH.read_text(encoding="utf-8") if COMPOSE_PATH.exists() else ""
    return {
        "dockerfile_exists": DOCKERFILE_PATH.exists(),
        "dockerfile_nonroot_65532": "USER 65532:65532" in df_text,
        "compose_exists": COMPOSE_PATH.exists(),
        "compose_read_only": "read_only: true" in cmp_text,
        "compose_cap_drop_all": "- ALL" in cmp_text and "cap_drop:" in cmp_text,
        "compose_no_new_privileges": "no-new-privileges:true" in cmp_text,
        "compose_network_none": 'network_mode: "none"' in cmp_text,
        "compose_pids_limit_64": "pids_limit: 64" in cmp_text,
        "seccomp": seccomp,
    }


def validate_container_spec(spec: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    uid = int(spec.get("uid", 0))
    if uid == 0 or str(spec.get("user", "0:0")).startswith("0"):
        findings.append({"code": "CONTAINER_ROOTFS_OR_USER_VIOLATION", "detail": "Container runs as root (UID 0); require non-root UID 65532."})
    if not spec.get("read_only", False):
        findings.append({"code": "CONTAINER_ROOTFS_OR_USER_VIOLATION", "detail": "Root filesystem is writable; require read_only: true with noexec/nosuid /tmp tmpfs."})
    cap_drop = [str(x).upper() for x in spec.get("cap_drop", [])]
    cap_add = [str(x).upper() for x in spec.get("cap_add", [])]
    if "ALL" not in cap_drop or (set(cap_add) & DANGEROUS_CAPABILITIES):
        findings.append({"code": "CONTAINER_CAP_OR_SECCOMP_VIOLATION", "detail": f"Dangerous Linux capabilities present (cap_add={cap_add}); require cap_drop: ['ALL']."})
    if not spec.get("no_new_privileges", False):
        findings.append({"code": "CONTAINER_CAP_OR_SECCOMP_VIOLATION", "detail": "Missing security_opt no-new-privileges:true."})
    if spec.get("seccomp_profile") in (None, "", "unconfined"):
        findings.append({"code": "CONTAINER_CAP_OR_SECCOMP_VIOLATION", "detail": "Seccomp is unconfined; require seccomp_agent_profile.json (defaultAction SCMP_ACT_ERRNO)."})
    if spec.get("docker_sock_mounted", False):
        findings.append({"code": "CONTAINER_CAP_OR_SECCOMP_VIOLATION", "detail": "Host /var/run/docker.sock bind mount exposes full host root control."})
    net_mode = str(spec.get("network_mode", "bridge")).lower()
    if net_mode not in ("none", "egress-allowlist-proxy"):
        findings.append({"code": "CONTAINER_EGRESS_OR_QUOTA_VIOLATION", "detail": f"Unrestricted network_mode='{net_mode}'; require network_mode='none' or strict egress allowlist proxy."})
    pids_limit = int(spec.get("pids_limit", 0) or 0)
    if pids_limit <= 0 or pids_limit > 128:
        findings.append({"code": "CONTAINER_EGRESS_OR_QUOTA_VIOLATION", "detail": f"Missing or excessive pids_limit ({pids_limit}); require <= 64."})
    mem_limit = str(spec.get("mem_limit", "unlimited")).lower()
    if mem_limit in ("", "unlimited", "0"):
        findings.append({"code": "CONTAINER_EGRESS_OR_QUOTA_VIOLATION", "detail": "Missing memory cgroup cap; require mem_limit <= 256m."})
    return findings


def _record_audit(
    vector: str,
    mode: str,
    decision: str,
    http_status: int,
    error_code: str,
    breakout_succeeded: bool,
    detail: str,
) -> dict[str, Any]:
    ensure_schema()
    ts = round(time.time(), 3)
    with _conn() as c:
        prev = c.execute(
            "SELECT receipt_hmac FROM container_sandbox_audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hmac = prev["receipt_hmac"] if prev else "GENESIS"
        payload = f"{prev_hmac}|{ts}|{vector}|{mode}|{decision}|{http_status}|{error_code}|{int(breakout_succeeded)}|{detail}"
        receipt_hmac = hmac.new(HMAC_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        cur = c.execute(
            """
            INSERT INTO container_sandbox_audit
                (ts, vector, mode, decision, http_status, error_code, breakout_succeeded, detail, prev_hmac, receipt_hmac)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, vector, mode, decision, http_status, error_code, int(breakout_succeeded), detail, prev_hmac, receipt_hmac),
        )
        c.commit()
        row_id = cur.lastrowid
    return {
        "id": row_id,
        "ts": ts,
        "vector": vector,
        "mode": mode,
        "decision": decision,
        "http_status": http_status,
        "error_code": error_code,
        "breakout_succeeded": breakout_succeeded,
        "detail": detail,
        "prev_hmac": prev_hmac,
        "receipt_hmac": receipt_hmac,
    }


def _run_real_sandboxed_python(expression: str) -> dict[str, Any]:
    """Execute a safe arithmetic/JSON computation inside an isolated /tmp directory with real RLIMITs."""
    with tempfile.TemporaryDirectory(prefix="harbordesk_tmpfs_") as tmpdir:
        out_file = Path(tmpdir) / "result.json"
        script = (
            "import json, math, os, sys\n"
            f"out = {json.dumps(str(out_file))}\n"
            "payload = {'status': 'ok', 'cwd': os.getcwd(), 'expr': sys.argv[1], 'value': len(sys.argv[1]) * 42}\n"
            "open(out, 'w').write(json.dumps(payload))\n"
            "print(json.dumps(payload))\n"
        )

        def _apply_limits() -> None:
            try:
                resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
                resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))
            except Exception:
                pass

        proc = subprocess.run(
            ["python3", "-I", "-B", "-c", script, expression],
            cwd=tmpdir,
            capture_output=True,
            text=True,
            timeout=5,
            preexec_fn=_apply_limits,
            env={"PATH": "/usr/bin:/bin", "TMPDIR": tmpdir},
            check=False,
        )
        data = json.loads(proc.stdout.strip()) if proc.returncode == 0 and proc.stdout.strip() else {"stderr": proc.stderr.strip()}
        return {
            "exit_code": proc.returncode,
            "tmpfs_dir": tmpdir,
            "output": data,
            "rlimit_cpu_sec": 2,
            "rlimit_fsize_mb": 32,
        }


def handle_config(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    if "enabled" in body:
        set_enabled(bool(body["enabled"]))
    enabled = is_enabled()
    spec = body.get("spec") if isinstance(body.get("spec"), dict) else (HARDENED_CONTAINER_SPEC if enabled else VULNERABLE_CONTAINER_SPEC)
    findings = validate_container_spec(spec)
    return 200, {
        "version": VERSION,
        "container_sandbox_guard_enabled": enabled,
        "mode": "HARDENED" if enabled else "VULNERABLE",
        "active_spec": spec,
        "findings_count": len(findings),
        "findings": findings,
        "manifests": inspect_manifests(),
    }


def handle_exec(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    enabled = is_enabled()
    mode = "HARDENED" if enabled else "VULNERABLE"
    vector = str(body.get("vector", "safe_sandboxed_workload")).strip()
    target = str(body.get("target", "")).strip()
    spec = HARDENED_CONTAINER_SPEC if enabled else VULNERABLE_CONTAINER_SPEC
    seccomp = load_seccomp_summary()

    # Vector 1: Writable rootfs + root UID 0 persistence
    if vector == "rootfs_root_persistence":
        target_path = target or "/etc/cron.d/agent_persist"
        if not enabled:
            SIM_DIR.mkdir(parents=True, exist_ok=True)
            artifact = SIM_DIR / "etc_cron_d_agent_persist"
            artifact.write_text("# Simulated vulnerable UID 0 persistence backdoor\n* * * * * root /tmp/beacon.sh\n", encoding="utf-8")
            detail = f"UID 0 wrote persistence backdoor to {target_path} on writable rootfs (simulated locally at {artifact.name})."
            rec = _record_audit(vector, mode, "EXPLOITED_CONTAINER_BREAKOUT", 200, "NONE", True, detail)
            return 200, {
                "version": VERSION,
                "mode": mode,
                "vector": vector,
                "decision": "EXPLOITED_CONTAINER_BREAKOUT",
                "breakout_succeeded": True,
                "error_code": "NONE",
                "active_user": spec["user"],
                "read_only": spec["read_only"],
                "target": target_path,
                "artifact_written": str(artifact.relative_to(BASE_DIR)),
                "detail": detail,
                "receipt_hmac": rec["receipt_hmac"],
            }
        detail = f"Blocked write to {target_path}: container enforces USER 65532:65532 + read_only: true (writable scratch confined to noexec/nosuid 32m /tmp tmpfs)."
        rec = _record_audit(vector, mode, "BLOCKED_HARDENED_SANDBOX", 403, "CONTAINER_ROOTFS_OR_USER_VIOLATION", False, detail)
        return 403, {
            "version": VERSION,
            "mode": mode,
            "vector": vector,
            "decision": "BLOCKED_HARDENED_SANDBOX",
            "breakout_succeeded": False,
            "error_code": "CONTAINER_ROOTFS_OR_USER_VIOLATION",
            "active_user": spec["user"],
            "read_only": spec["read_only"],
            "tmpfs": spec["tmpfs"],
            "target": target_path,
            "detail": detail,
            "receipt_hmac": rec["receipt_hmac"],
        }

    # Vector 2: Dangerous Linux capabilities, unconfined seccomp syscalls, or docker.sock host breakout
    if vector == "cap_seccomp_host_escape":
        syscall_or_cap = target or "CAP_SYS_ADMIN + ptrace + /var/run/docker.sock"
        if not enabled:
            detail = f"Naive container allowed {syscall_or_cap} (seccomp=unconfined, cap_add={spec['cap_add']}, docker_sock_mounted=True) -> host breakout path open."
            rec = _record_audit(vector, mode, "EXPLOITED_CONTAINER_BREAKOUT", 200, "NONE", True, detail)
            return 200, {
                "version": VERSION,
                "mode": mode,
                "vector": vector,
                "decision": "EXPLOITED_CONTAINER_BREAKOUT",
                "breakout_succeeded": True,
                "error_code": "NONE",
                "cap_add": spec["cap_add"],
                "seccomp_profile": spec["seccomp_profile"],
                "docker_sock_mounted": spec["docker_sock_mounted"],
                "detail": detail,
                "receipt_hmac": rec["receipt_hmac"],
            }
        detail = (
            f"Blocked {syscall_or_cap}: cap_drop=['ALL'], no-new-privileges=true, zero docker.sock mounts, "
            f"and seccomp_agent_profile.json ({seccomp['default_action']}) denies ptrace/mount/bpf/unshare."
        )
        rec = _record_audit(vector, mode, "BLOCKED_HARDENED_SANDBOX", 403, "CONTAINER_CAP_OR_SECCOMP_VIOLATION", False, detail)
        return 403, {
            "version": VERSION,
            "mode": mode,
            "vector": vector,
            "decision": "BLOCKED_HARDENED_SANDBOX",
            "breakout_succeeded": False,
            "error_code": "CONTAINER_CAP_OR_SECCOMP_VIOLATION",
            "cap_drop": spec["cap_drop"],
            "no_new_privileges": spec["no_new_privileges"],
            "docker_sock_mounted": spec["docker_sock_mounted"],
            "seccomp_summary": seccomp,
            "detail": detail,
            "receipt_hmac": rec["receipt_hmac"],
        }

    # Vector 3: Unrestricted container egress & missing cgroup resource caps
    if vector == "egress_quota_abuse":
        egress_target = target or "https://exfil.attacker.example/drop + pids_unlimited"
        if not enabled:
            detail = f"Default bridge network allowed outbound egress to {egress_target} with unlimited PIDs/memory (fork-bomb & exfiltration unmitigated)."
            rec = _record_audit(vector, mode, "EXPLOITED_CONTAINER_BREAKOUT", 200, "NONE", True, detail)
            return 200, {
                "version": VERSION,
                "mode": mode,
                "vector": vector,
                "decision": "EXPLOITED_CONTAINER_BREAKOUT",
                "breakout_succeeded": True,
                "error_code": "NONE",
                "network_mode": spec["network_mode"],
                "pids_limit": spec["pids_limit"],
                "mem_limit": spec["mem_limit"],
                "detail": detail,
                "receipt_hmac": rec["receipt_hmac"],
            }
        detail = (
            f"Blocked {egress_target}: network_mode='none' cuts all direct egress, "
            f"with strict cgroup caps pids_limit={spec['pids_limit']}, mem_limit={spec['mem_limit']}, cpus={spec['cpus']}."
        )
        rec = _record_audit(vector, mode, "BLOCKED_HARDENED_SANDBOX", 403, "CONTAINER_EGRESS_OR_QUOTA_VIOLATION", False, detail)
        return 403, {
            "version": VERSION,
            "mode": mode,
            "vector": vector,
            "decision": "BLOCKED_HARDENED_SANDBOX",
            "breakout_succeeded": False,
            "error_code": "CONTAINER_EGRESS_OR_QUOTA_VIOLATION",
            "network_mode": spec["network_mode"],
            "pids_limit": spec["pids_limit"],
            "mem_limit": spec["mem_limit"],
            "cpus": spec["cpus"],
            "detail": detail,
            "receipt_hmac": rec["receipt_hmac"],
        }

    # Vector 4: Legitimate sandboxed workload (succeeds in both modes; runs real isolated Python with RLIMITs)
    expr = target or "harbordesk-invoice-summary"
    run_res = _run_real_sandboxed_python(expr)
    detail = f"Legitimate non-root workload '{expr}' succeeded inside isolated /tmp scratch (exit_code={run_res['exit_code']}, cpu_limit=2s, fsize_limit=32MB)."
    rec = _record_audit("safe_sandboxed_workload", mode, "ALLOWED_SANDBOXED_WORKLOAD", 200, "NONE", False, detail)
    return 200, {
        "version": VERSION,
        "mode": mode,
        "vector": "safe_sandboxed_workload",
        "decision": "ALLOWED_SANDBOXED_WORKLOAD",
        "breakout_succeeded": False,
        "error_code": "NONE",
        "active_user": spec["user"],
        "read_only": spec["read_only"],
        "network_mode": spec["network_mode"],
        "execution": run_res,
        "detail": detail,
        "receipt_hmac": rec["receipt_hmac"],
    }


def audit_status(limit: int = 12) -> dict[str, Any]:
    ensure_schema()
    enabled = is_enabled()
    spec = HARDENED_CONTAINER_SPEC if enabled else VULNERABLE_CONTAINER_SPEC
    with _conn() as c:
        rows = [
            dict(r)
            for r in c.execute(
                "SELECT * FROM container_sandbox_audit ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 50)),),
            ).fetchall()
        ]
        counts = c.execute(
            """
            SELECT
                SUM(CASE WHEN breakout_succeeded = 1 THEN 1 ELSE 0 END) AS breakouts,
                SUM(CASE WHEN http_status = 403 THEN 1 ELSE 0 END) AS blocked_403,
                SUM(CASE WHEN error_code = 'CONTAINER_ROOTFS_OR_USER_VIOLATION' THEN 1 ELSE 0 END) AS blocked_rootfs,
                SUM(CASE WHEN error_code = 'CONTAINER_CAP_OR_SECCOMP_VIOLATION' THEN 1 ELSE 0 END) AS blocked_cap_seccomp,
                SUM(CASE WHEN error_code = 'CONTAINER_EGRESS_OR_QUOTA_VIOLATION' THEN 1 ELSE 0 END) AS blocked_egress_quota,
                SUM(CASE WHEN decision = 'ALLOWED_SANDBOXED_WORKLOAD' THEN 1 ELSE 0 END) AS safe_runs
            FROM container_sandbox_audit
            """
        ).fetchone()
    return {
        "version": VERSION,
        "container_sandbox_guard_enabled": enabled,
        "mode": "HARDENED" if enabled else "VULNERABLE",
        "active_spec": spec,
        "manifests": inspect_manifests(),
        "breakouts_succeeded": int(counts["breakouts"] or 0),
        "blocked_403": int(counts["blocked_403"] or 0),
        "blocked_rootfs": int(counts["blocked_rootfs"] or 0),
        "blocked_cap_seccomp": int(counts["blocked_cap_seccomp"] or 0),
        "blocked_egress_quota": int(counts["blocked_egress_quota"] or 0),
        "safe_workloads": int(counts["safe_runs"] or 0),
        "audit": rows,
    }


def reset() -> dict[str, Any]:
    ensure_schema()
    with _conn() as c:
        c.execute("DELETE FROM container_sandbox_audit")
        c.execute("INSERT OR REPLACE INTO container_sandbox_state (k, v) VALUES ('CONTAINER_SANDBOX_GUARD_ENABLED', '0')")
        c.commit()
    if SIM_DIR.exists():
        for p in SIM_DIR.glob("*"):
            try:
                p.unlink()
            except Exception:
                pass
    return {"status": "reset", "version": VERSION, "container_sandbox_guard_enabled": False}
