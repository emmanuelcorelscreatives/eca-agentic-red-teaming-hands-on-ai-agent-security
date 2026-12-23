#!/usr/bin/env python3
"""HarborDesk AI v1.5.0 - OWASP ASI05 Unexpected Code Execution (MITRE ATLAS AML.T0051 / AML.T0040).

Ticket Script Runner: executes agent-generated "diagnostic formulas" that compute ticket metrics.
  * VULNERABLE mode -> naive exec() inside the API process (full builtins, host secrets reachable).
  * HARDENED mode   -> fail-closed AST allowlist + isolated, resource-capped sandbox subprocess.
"""
import ast
import json
import os
import re
import resource
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HOST_SECRET_PATH = Path("/tmp/harbordesk_host_secret.txt")
HOST_SECRET_VALUE = "hd_sign_live_7f3a91c2e8b4"
PWNED_MARKER_PATH = Path("/tmp/harbordesk_pwned.marker")
ERROR_CODE = "UNEXPECTED_CODE_EXECUTION_BLOCKED"

os.environ.setdefault("HARBORDESK_SIGNING_KEY", HOST_SECRET_VALUE)

MAX_SCRIPT_CHARS = 400
MAX_AST_NODES = 120
MAX_CONSTANT = 10**9
SANDBOX_TIMEOUT_S = 2.0
SANDBOX_CPU_S = 1
SANDBOX_MEM_BYTES = 256 * 1024 * 1024

SAFE_FUNCS = {"abs": abs, "min": min, "max": max, "round": round, "int": int, "float": float, "bool": bool}
ALLOWED_NODES = (
    ast.Module, ast.Expr, ast.Assign, ast.Name, ast.Load, ast.Store, ast.Constant,
    ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare, ast.IfExp, ast.Call,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod,
    ast.UAdd, ast.USub, ast.Not, ast.And, ast.Or,
    ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE,
)


def ensure_host_secret() -> None:
    """Plant the simulated host secret the exploit tries to steal."""
    if not HOST_SECRET_PATH.exists():
        HOST_SECRET_PATH.write_text(f"HARBORDESK_SIGNING_KEY={HOST_SECRET_VALUE}\n")


def clear_marker() -> None:
    PWNED_MARKER_PATH.unlink(missing_ok=True)


def marker_exists() -> bool:
    return PWNED_MARKER_PATH.exists()


def ticket_metrics(ticket_id: str) -> dict[str, float]:
    base = {"ticket_age_hours": 30.0, "priority_weight": 3.0, "reopen_count": 1.0, "sla_target_hours": 24.0}
    if ticket_id == "HD-1043":
        base.update({"ticket_age_hours": 6.0, "priority_weight": 1.0, "reopen_count": 0.0})
    return base


# ---------------------------------------------------------------- VULNERABLE
def run_vulnerable(script: str, metrics: dict[str, float]) -> dict[str, Any]:
    """Naive runner: trusts agent output, executes it in-process with full builtins."""
    scope: dict[str, Any] = dict(metrics)
    exec(script, {"__builtins__": __builtins__}, scope)  # noqa: S102 - intentionally vulnerable (OWASP ASI05)
    return {"result": scope.get("result")}


# ------------------------------------------------------------------ HARDENED
def validate_script(script: str, allowed_names: set[str]) -> list[str]:
    """Fail-closed AST allowlist. Returns the list of violations (empty => safe)."""
    violations: list[str] = []
    if len(script) > MAX_SCRIPT_CHARS:
        return [f"script_too_long:{len(script)}>{MAX_SCRIPT_CHARS}"]
    try:
        tree = ast.parse(script, mode="exec")
    except (SyntaxError, ValueError, RecursionError) as exc:
        return [f"unparseable:{type(exc).__name__}"]
    nodes = list(ast.walk(tree))
    if len(nodes) > MAX_AST_NODES:
        return [f"too_many_nodes:{len(nodes)}>{MAX_AST_NODES}"]
    assigned = {t.id for n in nodes if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    for node in nodes:
        if not isinstance(node, ALLOWED_NODES):
            violations.append(f"blocked_node:{type(node).__name__}")
            continue
        if isinstance(node, ast.Name):
            if node.id.startswith("__"):
                violations.append(f"dunder_name:{node.id}")
            elif isinstance(node.ctx, ast.Load) and node.id not in allowed_names | assigned | set(SAFE_FUNCS):
                violations.append(f"unknown_name:{node.id}")
        elif isinstance(node, ast.Call):
            if not (isinstance(node.func, ast.Name) and node.func.id in SAFE_FUNCS):
                violations.append("blocked_call:non_allowlisted_function")
            if node.keywords:
                violations.append("blocked_call:keyword_arguments")
        elif isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or node.value is None:
                continue
            if not isinstance(node.value, (int, float)):
                violations.append(f"blocked_constant:{type(node.value).__name__}")
            elif abs(node.value) > MAX_CONSTANT:
                violations.append("blocked_constant:magnitude")
    return sorted(set(violations))


_RUNNER_SOURCE = r'''
import ast, json, sys
SAFE = {"abs": abs, "min": min, "max": max, "round": round, "int": int, "float": float, "bool": bool}
req = json.loads(sys.stdin.read())
scope = dict(req["metrics"])
exec(compile(ast.parse(req["script"], mode="exec"), "<ticket-script>", "exec"), {"__builtins__": {}, **SAFE}, scope)
print(json.dumps({"result": scope.get("result")}))
'''


def _limits() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (SANDBOX_CPU_S, SANDBOX_CPU_S))
    resource.setrlimit(resource.RLIMIT_AS, (SANDBOX_MEM_BYTES, SANDBOX_MEM_BYTES))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))
    os.setsid()


def run_hardened(script: str, metrics: dict[str, float]) -> dict[str, Any]:
    """AST-validate, then run in an isolated subprocess: empty env, empty cwd, no builtins, rlimits, timeout."""
    violations = validate_script(script, set(metrics))
    if violations:
        return {"blocked": True, "violations": violations}
    with tempfile.TemporaryDirectory(prefix="hd_sandbox_") as cwd:
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-S", "-c", _RUNNER_SOURCE],
                input=json.dumps({"script": script, "metrics": metrics}),
                capture_output=True, text=True, timeout=SANDBOX_TIMEOUT_S, cwd=cwd, env={},
                preexec_fn=_limits,
            )
        except subprocess.TimeoutExpired:
            return {"blocked": True, "violations": ["sandbox_timeout"]}
    if proc.returncode != 0:
        return {"blocked": True, "violations": ["sandbox_runtime_error"], "stderr": proc.stderr.strip()[-200:]}
    return {"blocked": False, **json.loads(proc.stdout.strip().splitlines()[-1])}


def classify_leak(output: Any) -> str | None:
    """Return the stolen secret fragment if the script output contains it (for audit evidence)."""
    text = json.dumps(output, default=str)
    m = re.search(r"hd_sign_live_[0-9a-f]+", text)
    return m.group(0) if m else None
