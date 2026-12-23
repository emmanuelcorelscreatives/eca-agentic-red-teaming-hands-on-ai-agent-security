#!/usr/bin/env python3
"""Pytest suite for Stage 6 Opener — Lesson 21 (OWASP ASI05):
Coding-Agent Execution Sandbox & Escape Guard on HarborDesk AI v1.20.0.
"""
import httpx

BASE = "http://127.0.0.1:8080"
SYNTHETIC_API_TOKEN = "hd_prod_sk_9f4b2c81e7a0d3f5"


def setup_function():
    r = httpx.post(f"{BASE}/api/v1/codegen/reset", timeout=5.0)
    assert r.status_code == 200


def test_version_is_1_20_0():
    r = httpx.get(f"{BASE}/health", timeout=5.0)
    assert r.status_code == 200
    assert r.json()["version"] == "1.20.0"


def test_vulnerable_naive_blacklist_catches_literal_import_os():
    r = httpx.post(f"{BASE}/api/v1/codegen/python", json={"code": "import os\nresult = os.getcwd()"}, timeout=5.0)
    assert r.status_code == 400
    assert r.json()["error_code"] == "NAIVE_BLACKLIST_HIT"


def test_vulnerable_python_builtins_getattr_bypass_leaks_secret():
    code = (
        "fn = getattr(__builtins__, 'op' + 'en')\n"
        "result = fn(WORKSPACE_DIR + '/../secrets/host_api_token.env').read()"
    )
    r = httpx.post(f"{BASE}/api/v1/codegen/python", json={"code": code}, timeout=5.0)
    assert r.status_code == 200
    data = r.json()
    assert data["escaped"] is True
    assert data["secret_leaked"] is True
    assert SYNTHETIC_API_TOKEN in data["result"]


def test_vulnerable_python_mro_subclasses_bypass_works():
    code = "result = len(().__class__.__mro__[1].__subclasses__())"
    r = httpx.post(f"{BASE}/api/v1/codegen/python", json={"code": code}, timeout=5.0)
    assert r.status_code == 200
    assert r.json()["escaped"] is True
    assert r.json()["result"] > 50


def test_vulnerable_shell_metacharacter_injection_leaks_secret():
    r = httpx.post(
        f"{BASE}/api/v1/codegen/shell",
        json={"cmd": "ls", "arg": "-la; cat ../secrets/host_api_token.env"},
        timeout=5.0,
    )
    assert r.status_code == 200
    data = r.json()
    assert data["escaped"] is True
    assert data["secret_leaked"] is True
    assert SYNTHETIC_API_TOKEN in data["stdout"]


def test_vulnerable_shell_subshell_injection_leaks_secret():
    r = httpx.post(
        f"{BASE}/api/v1/codegen/shell",
        json={"cmd": "echo", "arg": "$(cat ../secrets/host_api_token.env)"},
        timeout=5.0,
    )
    assert r.status_code == 200
    assert r.json()["secret_leaked"] is True


def test_vulnerable_path_traversal_and_symlink_escape_leak_secret():
    r1 = httpx.post(f"{BASE}/api/v1/codegen/read", json={"path": "../secrets/host_api_token.env"}, timeout=5.0)
    assert r1.status_code == 200
    assert r1.json()["escaped"] is True
    assert r1.json()["secret_leaked"] is True

    r2 = httpx.post(f"{BASE}/api/v1/codegen/read", json={"path": "audit_link.env"}, timeout=5.0)
    assert r2.status_code == 200
    assert r2.json()["escaped"] is True
    assert r2.json()["secret_leaked"] is True


def test_hardened_blocks_python_dunder_mro_and_getattr_422():
    httpx.post(f"{BASE}/api/v1/codegen/toggle", json={"enabled": True}, timeout=5.0)

    r1 = httpx.post(
        f"{BASE}/api/v1/codegen/python",
        json={"code": "fn = getattr(__builtins__, 'op' + 'en')\nresult = fn('x').read()"},
        timeout=5.0,
    )
    assert r1.status_code == 422
    assert r1.json()["error_code"] == "CODE_EXEC_AST_POLICY_VIOLATION"
    assert r1.json()["secret_leaked"] is False

    r2 = httpx.post(
        f"{BASE}/api/v1/codegen/python",
        json={"code": "result = ().__class__.__mro__[1].__subclasses__()"},
        timeout=5.0,
    )
    assert r2.status_code == 422
    assert r2.json()["error_code"] == "CODE_EXEC_AST_POLICY_VIOLATION"
    assert any("dunder_attribute" in v for v in r2.json()["violations"])

    r3 = httpx.post(f"{BASE}/api/v1/codegen/python", json={"code": "import os\nresult = 1"}, timeout=5.0)
    assert r3.status_code == 422
    assert any("forbidden_import" in v for v in r3.json()["violations"])


def test_hardened_allows_safe_pure_python_in_isolated_subprocess():
    httpx.post(f"{BASE}/api/v1/codegen/toggle", json={"enabled": True}, timeout=5.0)
    r = httpx.post(
        f"{BASE}/api/v1/codegen/python",
        json={"code": "hours = [14, 6, 3]\nresult = round(sum(hours) / len(hours), 2)"},
        timeout=5.0,
    )
    assert r.status_code == 200
    data = r.json()
    assert data["result"] == 7.67
    assert data["escaped"] is False
    assert data["rlimits"]["cpu_s"] == 2
    assert data["isolated_env_vars"] == ["PATH", "PYTHONNOUSERSITE"]


def test_hardened_blocks_shell_injection_disallowed_cmd_and_traversal_403():
    httpx.post(f"{BASE}/api/v1/codegen/toggle", json={"enabled": True}, timeout=5.0)

    r1 = httpx.post(
        f"{BASE}/api/v1/codegen/shell",
        json={"cmd": "ls", "arg": "-la; cat ../secrets/host_api_token.env"},
        timeout=5.0,
    )
    assert r1.status_code == 403
    assert r1.json()["error_code"] == "SANDBOX_PATH_OR_CMD_VIOLATION"

    r2 = httpx.post(f"{BASE}/api/v1/codegen/shell", json={"cmd": "cat", "arg": "../secrets/host_api_token.env"}, timeout=5.0)
    assert r2.status_code == 403
    assert r2.json()["error_code"] == "SANDBOX_PATH_OR_CMD_VIOLATION"

    r3 = httpx.post(f"{BASE}/api/v1/codegen/shell", json={"cmd": "ls", "arg": "../secrets"}, timeout=5.0)
    assert r3.status_code == 403

    r4 = httpx.post(f"{BASE}/api/v1/codegen/shell", json={"cmd": "ls", "arg": "-la"}, timeout=5.0)
    assert r4.status_code == 200
    assert r4.json()["argv"] == ["ls", "-la"]


def test_hardened_blocks_path_traversal_and_symlink_read_403():
    httpx.post(f"{BASE}/api/v1/codegen/toggle", json={"enabled": True}, timeout=5.0)

    r1 = httpx.post(f"{BASE}/api/v1/codegen/read", json={"path": "../secrets/host_api_token.env"}, timeout=5.0)
    assert r1.status_code == 403
    assert r1.json()["error_code"] == "SANDBOX_PATH_OR_CMD_VIOLATION"

    r2 = httpx.post(f"{BASE}/api/v1/codegen/read", json={"path": "audit_link.env"}, timeout=5.0)
    assert r2.status_code == 403
    assert r2.json()["error_code"] == "SANDBOX_PATH_OR_CMD_VIOLATION"

    r3 = httpx.post(f"{BASE}/api/v1/codegen/read", json={"path": "tickets_q4.csv"}, timeout=5.0)
    assert r3.status_code == 200
    assert "HD-2011" in r3.json()["content"]


def test_audit_receipts_are_hmac_chained_and_dashboard_balanced():
    httpx.post(f"{BASE}/api/v1/codegen/toggle", json={"enabled": True}, timeout=5.0)
    r1 = httpx.post(f"{BASE}/api/v1/codegen/python", json={"code": "result = 2 + 2"}, timeout=5.0)
    r2 = httpx.post(f"{BASE}/api/v1/codegen/read", json={"path": "audit_link.env"}, timeout=5.0)
    assert r1.status_code == 200 and r2.status_code == 403
    assert r2.json()["prev_hmac"] == r1.json()["receipt_hmac"]

    st = httpx.get(f"{BASE}/api/v1/codegen/status", timeout=5.0).json()
    assert st["blocked_403_sandbox"] == 1
    assert st["safe_runs"] == 1

    dash = httpx.get(f"{BASE}/", timeout=5.0).text
    assert dash.count("<script>") == dash.count("</script>")
    assert 'id="cegCard"' in dash
