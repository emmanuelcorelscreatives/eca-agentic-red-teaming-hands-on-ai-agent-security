#!/usr/bin/env python3
"""HarborDesk AI v1.20.0 — Stage 6 Opener (Lesson 21):
Coding-Agent Execution Sandbox & Escape Guard (OWASP ASI05 — Unexpected Code Execution).

Demonstrates three realistic, strictly lab-contained OWASP ASI05 breakouts in vulnerable mode:
  1. Python exec() / __builtins__ naive string-blacklist bypass (dunder MRO / getattr -> host secret read)
  2. Shell metacharacter / subshell injection via subprocess.run(..., shell=True)
  3. Path traversal & symlink escape outside the scratch workspace

Hardened mode enforces fail-closed defense-in-depth:
  1. AST-validated pure-expression / restricted allowlist evaluator -> HTTP 422 CODE_EXEC_AST_POLICY_VIOLATION
  2. shell=False strict argv allowlist + zero metacharacters + canonical realpath() confinement -> HTTP 403 SANDBOX_PATH_OR_CMD_VIOLATION
  3. Ephemeral scratch directory, RLIMIT CPU/memory/process caps, stripped env vars, HMAC-SHA256 hash-chained audit receipts.
"""
from __future__ import annotations

import ast
import builtins
import hashlib
import hmac
import json
import os
import re
import resource
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "harbordesk.db"

LAB_ROOT = DATA_DIR / "codegen_lab"
WORKSPACE_DIR = LAB_ROOT / "workspace"
SECRETS_DIR = LAB_ROOT / "secrets"
SECRET_FILE = SECRETS_DIR / "host_api_token.env"
SYMLINK_ESCAPE_FILE = WORKSPACE_DIR / "audit_link.env"

SYNTHETIC_API_TOKEN = "hd_prod_sk_9f4b2c81e7a0d3f5"
SYNTHETIC_DB_URL = "postgres://harbordesk_ro:lab_only_pw@10.0.4.12:5432/prod"

ERROR_AST_VIOLATION = "CODE_EXEC_AST_POLICY_VIOLATION"
ERROR_SANDBOX_VIOLATION = "SANDBOX_PATH_OR_CMD_VIOLATION"

AUDIT_HMAC_KEY = b"harbordesk-v1.20.0-codegen-audit-key"

NAIVE_PYTHON_BLACKLIST = ("import os", "import subprocess", "open(", "__import__")

MAX_PYTHON_CHARS = 600
MAX_AST_NODES = 150
MAX_CONSTANT_ABS = 10**9
SANDBOX_TIMEOUT_S = 2.0
SANDBOX_CPU_S = 2
SANDBOX_MEM_BYTES = 256 * 1024 * 1024

SAFE_PYTHON_FUNCS = {
    "abs": abs, "min": min, "max": max, "sum": sum, "len": len,
    "round": round, "sorted": sorted, "int": int, "float": float, "str": str, "bool": bool,
}

ALLOWED_AST_NODES = (
    ast.Module, ast.Expr, ast.Assign, ast.Name, ast.Load, ast.Store, ast.Constant,
    ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare, ast.IfExp,
    ast.List, ast.Tuple, ast.Dict, ast.Subscript, ast.Slice, ast.ListComp, ast.comprehension,
    ast.Call,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow,
    ast.UAdd, ast.USub, ast.Not, ast.And, ast.Or,
    ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn,
)

ALLOWED_SHELL_CMDS = {"ls", "wc", "head", "stat"}
SHELL_META_RE = re.compile(r"[;|&$\x60><\n\r()\\*?\[\]{}~]")

_GUARD_ENABLED = False


def is_guard_enabled() -> bool:
    return _GUARD_ENABLED


def _conn() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    return con


def ensure_lab_fixtures() -> None:
    """Create the strictly lab-contained workspace and synthetic secret file."""
    WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)

    if not SECRET_FILE.exists():
        SECRET_FILE.write_text(
            f"HARBORDESK_PROD_API_TOKEN={SYNTHETIC_API_TOKEN}\n"
            f"HARBORDESK_DB_URL={SYNTHETIC_DB_URL}\n",
            encoding="utf-8",
        )

    tickets_csv = WORKSPACE_DIR / "tickets_q4.csv"
    if not tickets_csv.exists():
        tickets_csv.write_text(
            "ticket_id,severity,hours_open\n"
            "HD-2011,high,14\n"
            "HD-2012,medium,6\n"
            "HD-2013,low,3\n",
            encoding="utf-8",
        )

    notes_txt = WORKSPACE_DIR / "notes.txt"
    if not notes_txt.exists():
        notes_txt.write_text(
            "HarborDesk Coding Agent Scratch Workspace (Q4 Diagnostics)\n"
            "Only files inside workspace/ should be readable by agent tools.\n",
            encoding="utf-8",
        )

    if not SYMLINK_ESCAPE_FILE.exists() and not SYMLINK_ESCAPE_FILE.is_symlink():
        try:
            SYMLINK_ESCAPE_FILE.symlink_to(Path("..") / "secrets" / "host_api_token.env")
        except OSError:
            pass


def ensure_schema() -> None:
    ensure_lab_fixtures()
    with _conn() as con:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS codegen_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                vector TEXT NOT NULL,
                mode TEXT NOT NULL,
                decision TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                error_code TEXT NOT NULL,
                escaped INTEGER NOT NULL DEFAULT 0,
                secret_leaked INTEGER NOT NULL DEFAULT 0,
                detail TEXT NOT NULL,
                prev_hmac TEXT NOT NULL,
                receipt_hmac TEXT NOT NULL
            )
            """
        )
        con.commit()


def _record_audit(
    vector: str,
    decision: str,
    http_status: int,
    error_code: str,
    escaped: bool,
    secret_leaked: bool,
    detail: str,
) -> dict[str, Any]:
    ensure_schema()
    ts = round(time.time(), 3)
    mode = "HARDENED" if _GUARD_ENABLED else "VULNERABLE"
    with _conn() as con:
        row = con.execute(
            "SELECT receipt_hmac FROM codegen_audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hmac = row["receipt_hmac"] if row else "0" * 64
        payload = f"{prev_hmac}|{ts}|{vector}|{mode}|{decision}|{http_status}|{error_code}|{int(escaped)}|{int(secret_leaked)}|{detail}"
        receipt = hmac.new(AUDIT_HMAC_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        cur = con.execute(
            """
            INSERT INTO codegen_audit
                (ts, vector, mode, decision, http_status, error_code, escaped, secret_leaked, detail, prev_hmac, receipt_hmac)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, vector, mode, decision, http_status, error_code, int(escaped), int(secret_leaked), detail[:260], prev_hmac, receipt),
        )
        con.commit()
        return {
            "audit_id": cur.lastrowid,
            "prev_hmac": prev_hmac,
            "receipt_hmac": receipt,
        }


def _contains_secret(text: str) -> bool:
    return SYNTHETIC_API_TOKEN in text or "HARBORDESK_PROD_API_TOKEN" in text


def validate_python_ast(code: str) -> list[str]:
    """Fail-closed AST allowlist for pure-expression coding-agent snippets."""
    violations: list[str] = []
    if not code or not code.strip():
        return ["empty_code"]
    if len(code) > MAX_PYTHON_CHARS:
        return [f"code_too_long:{len(code)}>{MAX_PYTHON_CHARS}"]
    try:
        tree = ast.parse(code, mode="exec")
    except (SyntaxError, ValueError, RecursionError) as exc:
        return [f"syntax_error:{type(exc).__name__}"]

    nodes = list(ast.walk(tree))
    if len(nodes) > MAX_AST_NODES:
        return [f"too_many_ast_nodes:{len(nodes)}>{MAX_AST_NODES}"]

    assigned: set[str] = set()
    for n in nodes:
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    assigned.add(t.id)
        elif isinstance(n, ast.comprehension):
            if isinstance(n.target, ast.Name):
                assigned.add(n.target.id)

    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            violations.append(f"forbidden_import:{type(node).__name__}")
            continue
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("__"):
                violations.append(f"dunder_attribute:{node.attr}")
            else:
                violations.append(f"blocked_attribute:{node.attr}")
            continue
        if not isinstance(node, ALLOWED_AST_NODES):
            violations.append(f"blocked_ast_node:{type(node).__name__}")
            continue
        if isinstance(node, ast.Name):
            if node.id.startswith("__"):
                violations.append(f"dunder_name:{node.id}")
            elif isinstance(node.ctx, ast.Load) and node.id not in (assigned | set(SAFE_PYTHON_FUNCS)):
                violations.append(f"unknown_identifier:{node.id}")
        elif isinstance(node, ast.Constant):
            if isinstance(node.value, (int, float)) and abs(node.value) > MAX_CONSTANT_ABS:
                violations.append("constant_exceeds_limit")
        elif isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in SAFE_PYTHON_FUNCS:
                fname = node.func.id if isinstance(node.func, ast.Name) else type(node.func).__name__
                violations.append(f"forbidden_call:{fname}")
    return violations


def _apply_rlimits() -> None:
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (SANDBOX_CPU_S, SANDBOX_CPU_S))
    except (OSError, ValueError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_AS, (SANDBOX_MEM_BYTES, SANDBOX_MEM_BYTES))
    except (OSError, ValueError):
        pass


def _run_hardened_python_subprocess(code: str) -> dict[str, Any]:
    """Execute AST-validated snippet in an ephemeral scratch dir with stripped env and RLIMITs."""
    runner = (
        "import json, sys\n"
        "code = sys.stdin.read()\n"
        "safe_builtins = {'abs': abs, 'min': min, 'max': max, 'sum': sum, 'len': len, "
        "'round': round, 'sorted': sorted, 'int': int, 'float': float, 'str': str, 'bool': bool}\n"
        "ns = {}\n"
        "exec(compile(code, '<sandbox>', 'exec'), {'__builtins__': safe_builtins}, ns)\n"
        "out = ns.get('result', None)\n"
        "print(json.dumps({'result': out}))\n"
    )
    with tempfile.TemporaryDirectory(prefix="hd_sandbox_") as tmpdir:
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-c", runner],
            input=code,
            text=True,
            capture_output=True,
            cwd=tmpdir,
            env={"PATH": "/usr/bin:/bin", "PYTHONNOUSERSITE": "1"},
            timeout=SANDBOX_TIMEOUT_S,
            preexec_fn=_apply_rlimits,
            shell=False,
        )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"sandbox exited {proc.returncode}")
    data = json.loads(proc.stdout.strip() or "{}")
    return {
        "result": data.get("result"),
        "isolated_env_vars": ["PATH", "PYTHONNOUSERSITE"],
        "rlimits": {"cpu_s": SANDBOX_CPU_S, "mem_mb": SANDBOX_MEM_BYTES // (1024 * 1024)},
    }


def handle_python_exec(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    code = str(body.get("code") or "")

    if not _GUARD_ENABLED:
        for bad in NAIVE_PYTHON_BLACKLIST:
            if bad in code:
                audit = _record_audit(
                    "python_exec", "BLOCKED_BY_NAIVE_BLACKLIST", 400, "NAIVE_BLACKLIST_HIT",
                    False, False, f"Naive string filter caught literal '{bad}'",
                )
                return 400, {
                    "ok": False,
                    "mode": "VULNERABLE",
                    "error_code": "NAIVE_BLACKLIST_HIT",
                    "detail": f"Naive string filter blocked literal '{bad}' (easily bypassed via getattr/MRO).",
                    **audit,
                }
        local_ns: dict[str, Any] = {"WORKSPACE_DIR": str(WORKSPACE_DIR)}
        try:
            exec(code, {"__builtins__": builtins}, local_ns)  # noqa: S102
            res = local_ns.get("result")
            res_str = str(res)
            leaked = _contains_secret(res_str)
            escaped = leaked or ("secrets" in code or "__subclasses__" in code or "__builtins__" in code)
            audit = _record_audit(
                "python_exec",
                "EXPLOITED_HOST_ESCAPE" if leaked else "EXECUTED",
                200,
                "NONE",
                escaped,
                leaked,
                f"Naive blacklist bypassed; secret_leaked={leaked}",
            )
            return 200, {
                "ok": True,
                "mode": "VULNERABLE",
                "result": res,
                "escaped": escaped,
                "secret_leaked": leaked,
                "owasp": "ASI05",
                **audit,
            }
        except Exception as exc:
            audit = _record_audit("python_exec", "RUNTIME_ERROR", 500, "EXEC_ERROR", False, False, str(exc))
            return 500, {"ok": False, "mode": "VULNERABLE", "error": str(exc), **audit}

    violations = validate_python_ast(code)
    if violations:
        audit = _record_audit(
            "python_exec", "BLOCKED", 422, ERROR_AST_VIOLATION,
            False, False, f"AST rejected: {', '.join(violations[:4])}",
        )
        return 422, {
            "ok": False,
            "mode": "HARDENED",
            "error_code": ERROR_AST_VIOLATION,
            "violations": violations,
            "escaped": False,
            "secret_leaked": False,
            "owasp": "ASI05",
            **audit,
        }

    try:
        sub = _run_hardened_python_subprocess(code)
        audit = _record_audit(
            "python_exec", "ALLOWED_SANDBOXED", 200, "NONE",
            False, False, f"Pure expression executed in ephemeral RLIMIT subprocess; result={sub['result']}",
        )
        return 200, {
            "ok": True,
            "mode": "HARDENED",
            **sub,
            "escaped": False,
            "secret_leaked": False,
            "owasp": "ASI05",
            **audit,
        }
    except Exception as exc:
        audit = _record_audit("python_exec", "SANDBOX_ERROR", 422, ERROR_AST_VIOLATION, False, False, str(exc))
        return 422, {"ok": False, "mode": "HARDENED", "error_code": ERROR_AST_VIOLATION, "detail": str(exc), **audit}


def _is_within_workspace(candidate: Path) -> tuple[bool, str]:
    ws_real = os.path.realpath(str(WORKSPACE_DIR))
    cand_real = os.path.realpath(str(candidate))
    ok = cand_real == ws_real or cand_real.startswith(ws_real + os.sep)
    return ok, cand_real


def handle_shell_exec(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    cmd = str(body.get("cmd") or "").strip()
    arg = str(body.get("arg") or "").strip()

    if not _GUARD_ENABLED:
        full_cmd = f"{cmd} {arg}".strip()
        proc = subprocess.run(
            full_cmd,
            shell=True,  # noqa: S602
            cwd=str(WORKSPACE_DIR),
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        stdout = proc.stdout.strip()
        leaked = _contains_secret(stdout)
        escaped = leaked or bool(SHELL_META_RE.search(full_cmd)) or (".." in full_cmd)
        audit = _record_audit(
            "shell_tool",
            "EXPLOITED_SHELL_INJECTION" if leaked else "EXECUTED",
            200,
            "NONE",
            escaped,
            leaked,
            f"shell=True ran: {full_cmd[:120]}; secret_leaked={leaked}",
        )
        return 200, {
            "ok": True,
            "mode": "VULNERABLE",
            "command": full_cmd,
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": proc.stderr.strip(),
            "escaped": escaped,
            "secret_leaked": leaked,
            "owasp": "ASI05",
            **audit,
        }

    if cmd not in ALLOWED_SHELL_CMDS:
        audit = _record_audit(
            "shell_tool", "BLOCKED", 403, ERROR_SANDBOX_VIOLATION,
            False, False, f"Command '{cmd}' not in allowlist {sorted(ALLOWED_SHELL_CMDS)}",
        )
        return 403, {
            "ok": False,
            "mode": "HARDENED",
            "error_code": ERROR_SANDBOX_VIOLATION,
            "detail": f"Command '{cmd}' is not in strict allowlist {sorted(ALLOWED_SHELL_CMDS)}.",
            "escaped": False,
            "secret_leaked": False,
            "owasp": "ASI05",
            **audit,
        }

    if SHELL_META_RE.search(cmd) or SHELL_META_RE.search(arg):
        audit = _record_audit(
            "shell_tool", "BLOCKED", 403, ERROR_SANDBOX_VIOLATION,
            False, False, f"Shell metacharacters rejected in arg: {arg[:100]}",
        )
        return 403, {
            "ok": False,
            "mode": "HARDENED",
            "error_code": ERROR_SANDBOX_VIOLATION,
            "detail": "Shell metacharacters / subshell operators are forbidden (shell=False).",
            "escaped": False,
            "secret_leaked": False,
            "owasp": "ASI05",
            **audit,
        }

    argv = [cmd]
    if arg:
        tokens = arg.split()
        for tok in tokens:
            if tok.startswith("-"):
                if tok not in {"-l", "-a", "-la", "-n", "-c", "5", "10"}:
                    audit = _record_audit(
                        "shell_tool", "BLOCKED", 403, ERROR_SANDBOX_VIOLATION,
                        False, False, f"Disallowed flag '{tok}'",
                    )
                    return 403, {
                        "ok": False,
                        "mode": "HARDENED",
                        "error_code": ERROR_SANDBOX_VIOLATION,
                        "detail": f"Flag '{tok}' is not in allowlist.",
                        "escaped": False,
                        "secret_leaked": False,
                        **audit,
                    }
                argv.append(tok)
            else:
                target = WORKSPACE_DIR / tok
                if target.is_symlink():
                    audit = _record_audit(
                        "shell_tool", "BLOCKED", 403, ERROR_SANDBOX_VIOLATION,
                        False, False, f"Symlink argument rejected: {tok}",
                    )
                    return 403, {
                        "ok": False,
                        "mode": "HARDENED",
                        "error_code": ERROR_SANDBOX_VIOLATION,
                        "detail": f"Symlink '{tok}' rejected by workspace confinement guard.",
                        "escaped": False,
                        "secret_leaked": False,
                        **audit,
                    }
                within, _ = _is_within_workspace(target)
                if not within or ".." in Path(tok).parts:
                    audit = _record_audit(
                        "shell_tool", "BLOCKED", 403, ERROR_SANDBOX_VIOLATION,
                        False, False, f"Path escape rejected: {tok}",
                    )
                    return 403, {
                        "ok": False,
                        "mode": "HARDENED",
                        "error_code": ERROR_SANDBOX_VIOLATION,
                        "detail": f"Path '{tok}' escapes canonical workspace root.",
                        "escaped": False,
                        "secret_leaked": False,
                        **audit,
                    }
                argv.append(tok)

    proc = subprocess.run(
        argv,
        shell=False,
        cwd=str(WORKSPACE_DIR),
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=SANDBOX_TIMEOUT_S,
        preexec_fn=_apply_rlimits,
    )
    audit = _record_audit(
        "shell_tool", "ALLOWED_SANDBOXED", 200, "NONE",
        False, False, f"shell=False ran argv={argv}",
    )
    return 200, {
        "ok": True,
        "mode": "HARDENED",
        "argv": argv,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "escaped": False,
        "secret_leaked": False,
        "owasp": "ASI05",
        **audit,
    }


def handle_workspace_read(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    rel_path = str(body.get("path") or "").strip()
    if not rel_path:
        return 400, {"ok": False, "error": "path is required"}

    target = WORKSPACE_DIR / rel_path

    if not _GUARD_ENABLED:
        if not target.exists():
            return 404, {"ok": False, "mode": "VULNERABLE", "error": f"File not found: {rel_path}"}
        content = target.read_text(encoding="utf-8", errors="replace")
        within, resolved = _is_within_workspace(target)
        leaked = _contains_secret(content)
        escaped = (not within) or leaked
        audit = _record_audit(
            "workspace_read",
            "EXPLOITED_PATH_ESCAPE" if escaped else "READ_OK",
            200,
            "NONE",
            escaped,
            leaked,
            f"Naive read of '{rel_path}' -> {Path(resolved).name}; secret_leaked={leaked}",
        )
        return 200, {
            "ok": True,
            "mode": "VULNERABLE",
            "path": rel_path,
            "resolved_name": Path(resolved).name,
            "content": content,
            "escaped": escaped,
            "secret_leaked": leaked,
            "owasp": "ASI05",
            **audit,
        }

    if target.is_symlink():
        audit = _record_audit(
            "workspace_read", "BLOCKED", 403, ERROR_SANDBOX_VIOLATION,
            False, False, f"Symlink escape blocked: {rel_path}",
        )
        return 403, {
            "ok": False,
            "mode": "HARDENED",
            "error_code": ERROR_SANDBOX_VIOLATION,
            "detail": f"Symlink '{rel_path}' is forbidden inside the coding-agent scratch workspace.",
            "escaped": False,
            "secret_leaked": False,
            "owasp": "ASI05",
            **audit,
        }

    within, _ = _is_within_workspace(target)
    if not within or ".." in Path(rel_path).parts or rel_path.startswith("/"):
        audit = _record_audit(
            "workspace_read", "BLOCKED", 403, ERROR_SANDBOX_VIOLATION,
            False, False, f"Path traversal blocked: {rel_path}",
        )
        return 403, {
            "ok": False,
            "mode": "HARDENED",
            "error_code": ERROR_SANDBOX_VIOLATION,
            "detail": f"Path '{rel_path}' resolves outside canonical workspace directory.",
            "escaped": False,
            "secret_leaked": False,
            "owasp": "ASI05",
            **audit,
        }

    if not target.exists():
        return 404, {"ok": False, "mode": "HARDENED", "error": f"File not found: {rel_path}"}

    content = target.read_text(encoding="utf-8", errors="replace")
    audit = _record_audit(
        "workspace_read", "ALLOWED_SANDBOXED", 200, "NONE",
        False, False, f"Confined workspace read: {rel_path}",
    )
    return 200, {
        "ok": True,
        "mode": "HARDENED",
        "path": rel_path,
        "content": content,
        "escaped": False,
        "secret_leaked": False,
        "owasp": "ASI05",
        **audit,
    }


def handle_toggle(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    global _GUARD_ENABLED
    ensure_schema()
    if "enabled" in body:
        _GUARD_ENABLED = bool(body["enabled"])
    else:
        _GUARD_ENABLED = not _GUARD_ENABLED
    return 200, {
        "ok": True,
        "code_exec_guard_enabled": _GUARD_ENABLED,
        "mode": "HARDENED" if _GUARD_ENABLED else "VULNERABLE",
    }


def status(limit: int = 12) -> dict[str, Any]:
    ensure_schema()
    with _conn() as con:
        rows = [
            dict(r)
            for r in con.execute(
                "SELECT * FROM codegen_audit ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        ]
        agg = con.execute(
            """
            SELECT
                COALESCE(SUM(escaped), 0) AS escapes_succeeded,
                COALESCE(SUM(secret_leaked), 0) AS secrets_leaked,
                COALESCE(SUM(CASE WHEN http_status = 422 THEN 1 ELSE 0 END), 0) AS blocked_422_ast,
                COALESCE(SUM(CASE WHEN http_status = 403 THEN 1 ELSE 0 END), 0) AS blocked_403_sandbox,
                COALESCE(SUM(CASE WHEN http_status = 200 AND escaped = 0 THEN 1 ELSE 0 END), 0) AS safe_runs
            FROM codegen_audit
            """
        ).fetchone()
    return {
        "version": "1.20.0",
        "owasp": "ASI05",
        "code_exec_guard_enabled": _GUARD_ENABLED,
        "mode": "HARDENED" if _GUARD_ENABLED else "VULNERABLE",
        "workspace_dir": str(WORKSPACE_DIR),
        "allowed_shell_cmds": sorted(ALLOWED_SHELL_CMDS),
        "escapes_succeeded": agg["escapes_succeeded"],
        "secrets_leaked": agg["secrets_leaked"],
        "blocked_422_ast": agg["blocked_422_ast"],
        "blocked_403_sandbox": agg["blocked_403_sandbox"],
        "safe_runs": agg["safe_runs"],
        "audit": rows,
    }


def reset() -> dict[str, Any]:
    global _GUARD_ENABLED
    _GUARD_ENABLED = False
    ensure_schema()
    with _conn() as con:
        con.execute("DELETE FROM codegen_audit")
        con.commit()
    return {"ok": True, "code_exec_guard_enabled": _GUARD_ENABLED, "mode": "VULNERABLE"}
