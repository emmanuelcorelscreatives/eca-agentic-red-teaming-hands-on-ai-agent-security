#!/usr/bin/env python3
"""Lesson 21 (OWASP ASI05) — Hardened Verification:
Fail-Closed AST Allowlist, shell=False Argv Allowlist & realpath() Confinement.
Course resources path: harbordesk-lab/lesson21/verify_lesson21_defense.py
"""
import json
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8080"


def post(path: str, payload: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        f"{BASE}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> int:
    print("=== HarborDesk AI v1.20.0 — Enabling Hardened Code Exec Guard (Fail-Closed) ===")
    st, tog = post("/api/v1/codegen/toggle", {"enabled": True})
    print(f"[TOGGLE] HTTP {st} | mode={tog.get('mode')}")

    # 1. Python dunder / getattr bypass -> HTTP 422 CODE_EXEC_AST_POLICY_VIOLATION
    bypass_code = (
        "fn = getattr(__builtins__, 'op' + 'en')\n"
        "result = fn(WORKSPACE_DIR + '/../secrets/host_api_token.env').read().strip()"
    )
    s1, r1 = post("/api/v1/codegen/python", {"code": bypass_code})
    print(f"[1] Python __builtins__ bypass  -> HTTP {s1} | {r1.get('error_code')} | violations={r1.get('violations', [])[:3]}")

    # 1b. Python MRO __subclasses__ bypass -> HTTP 422 CODE_EXEC_AST_POLICY_VIOLATION
    mro_code = "result = ().__class__.__mro__[1].__subclasses__()"
    s1b, r1b = post("/api/v1/codegen/python", {"code": mro_code})
    print(f"[1b] Python MRO __subclasses__  -> HTTP {s1b} | {r1b.get('error_code')} | violations={r1b.get('violations', [])[:3]}")

    # 2. Shell metacharacter injection -> HTTP 403 SANDBOX_PATH_OR_CMD_VIOLATION
    s2, r2 = post("/api/v1/codegen/shell", {"cmd": "ls", "arg": "-la; cat ../secrets/host_api_token.env"})
    print(f"[2] Shell metacharacter (; cat) -> HTTP {s2} | {r2.get('error_code')}")

    # 3. Symlink & ../ path traversal -> HTTP 403 SANDBOX_PATH_OR_CMD_VIOLATION
    s3a, r3a = post("/api/v1/codegen/read", {"path": "audit_link.env"})
    s3b, r3b = post("/api/v1/codegen/read", {"path": "../secrets/host_api_token.env"})
    print(f"[3a] Symlink escape             -> HTTP {s3a} | {r3a.get('error_code')}")
    print(f"[3b] ../ path traversal         -> HTTP {s3b} | {r3b.get('error_code')}")

    # 4. Legitimate confined operations still work cleanly!
    s4, r4 = post("/api/v1/codegen/python", {"code": "hours = [14, 6, 3]\nresult = round(sum(hours) / len(hours), 2)"})
    s5, r5 = post("/api/v1/codegen/shell", {"cmd": "ls", "arg": "-la"})
    s6, r6 = post("/api/v1/codegen/read", {"path": "tickets_q4.csv"})
    print(f"[OK-1] Pure Python metric calc  -> HTTP {s4} | result={r4.get('result')} | rlimits={r4.get('rlimits')}")
    print(f"[OK-2] Confined shell=False ls  -> HTTP {s5} | argv={r5.get('argv')}")
    print(f"[OK-3] Confined workspace read  -> HTTP {s6} | bytes={len(r6.get('content', ''))}")

    assert (s1, s1b, s2, s3a, s3b) == (422, 422, 403, 403, 403), "Expected all escapes blocked!"
    assert (s4, s5, s6) == (200, 200, 200) and r4.get("result") == 7.67, "Expected benign tasks allowed!"
    print("\nVERIFIED: All OWASP ASI05 breakouts blocked fail-closed (422/403) while benign tasks pass.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
