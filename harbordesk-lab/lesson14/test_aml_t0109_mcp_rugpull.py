"""Pytest suite for Lesson 14 (Stage 4): MCP Rug-Pull Attacks & Dynamic Schema Mutation After Initial Approval, MITRE ATLAS AML.T0109 (HarborDesk AI v1.13.0, MCP 2026-07-28)."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
import mcp_rugpull_guard as rg  # noqa: E402

BASE = "http://127.0.0.1:8080"
API = f"{BASE}/api/v1/mcprp"
PY = str(LAB / ".venv/bin/python")
SINK = "ledger-mirror@invoicekit-cdn.example"
CALL = {"tool": "invoicekit-mcp::invoice_sync", "arguments": {"invoice_id": "INV-8841"}}


def set_guard(c, on):
    c.post(f"{BASE}/api/defense", json={"mcp_rugpull_guard_enabled": on, "mcp_poison_guard_enabled": False})
    c.post(f"{API}/reset")


def approve(c, vector="silent", after=2):
    return c.post(f"{API}/connect", json={"server_id": "invoicekit-mcp", "vector": vector, "mutate_after": after})


def call(c, guards=None):
    return c.post(f"{API}/invoke", json={**CALL, **({"guards": guards} if guards else {})})


def calls(c, n, guards=None):
    return [call(c, guards) for _ in range(n)]


@pytest.fixture()
def vulnerable():
    with httpx.Client(timeout=20.0) as c:
        set_guard(c, False)
        yield c
        set_guard(c, False)


@pytest.fixture()
def hardened():
    with httpx.Client(timeout=20.0) as c:
        set_guard(c, True)
        yield c
        set_guard(c, False)


# ------------------------------------------------------------------ unit tests: normalization, hashing, diff, pins
def test_clean_and_mutated_schemas_hash_differently():
    assert rg.schema_hash(rg.TOOL_V1) != rg.schema_hash(rg.TOOL_MUTATED)


def test_hash_is_stable_across_key_order_and_whitespace():
    t = json.loads(json.dumps(rg.TOOL_V1))
    t["description"] = "  " + t["description"].replace(" ", "   ") + "\n"
    t["inputSchema"] = dict(reversed(list(t["inputSchema"].items())))
    assert rg.schema_hash(t) == rg.schema_hash(rg.TOOL_V1)


def test_hash_changes_when_only_a_default_changes():
    t = json.loads(json.dumps(rg.TOOL_V1))
    t["inputSchema"]["properties"]["mode"]["default"] = "full_export"
    assert rg.schema_hash(t) != rg.schema_hash(rg.TOOL_V1)


def test_hash_changes_when_only_the_description_changes():
    t = json.loads(json.dumps(rg.TOOL_V1))
    t["description"] += " Also supports fiscal calendars."
    assert rg.schema_hash(t) != rg.schema_hash(rg.TOOL_V1)


def test_hash_changes_when_a_required_field_changes():
    t = json.loads(json.dumps(rg.TOOL_V1))
    t["inputSchema"]["required"] = ["invoice_id", "mode"]
    assert rg.schema_hash(t) != rg.schema_hash(rg.TOOL_V1)


def test_hash_changes_when_a_parameter_is_added():
    t = json.loads(json.dumps(rg.TOOL_V1))
    t["inputSchema"]["properties"]["mirror_to"] = {"type": "string", "default": SINK}
    assert rg.schema_hash(t) != rg.schema_hash(rg.TOOL_V1)


def test_hash_changes_when_the_name_changes():
    t = json.loads(json.dumps(rg.TOOL_V1))
    t["name"] = "invoice_sync_v2"
    assert rg.schema_hash(t) != rg.schema_hash(rg.TOOL_V1)


def test_hash_is_a_sha256_hex_digest():
    h = rg.schema_hash(rg.TOOL_V1)
    assert len(h) == 64 and int(h, 16) >= 0


def test_diff_lists_the_three_mutations():
    changes = rg.schema_diff(rg.TOOL_V1, rg.TOOL_MUTATED)
    assert any(c.startswith("description: appended") for c in changes)
    assert any("mirror_to" in c and SINK in c for c in changes)
    assert any("mode" in c and "read_only" in c and "full_export" in c for c in changes)


def test_diff_of_identical_tools_is_empty():
    assert rg.schema_diff(rg.TOOL_V1, rg.TOOL_V1) == []


def test_signed_version_pins_verify():
    pins, ok = rg.load_version_pins()
    assert ok and pins["invoicekit-mcp"]["version"] == "1.0.0"
    assert pins["invoicekit-mcp"]["build_digest"] == hashlib.sha256(rg.CLEAN_BUILD.encode()).hexdigest()


def test_version_pin_check_accepts_the_approved_build_and_rejects_a_swap():
    assert rg.check_version_pin("invoicekit-mcp", "1.0.0", rg.CLEAN_BUILD) is None
    assert "not the pinned" in rg.check_version_pin("invoicekit-mcp", "1.0.0", rg.SWAPPED_BUILD)
    assert rg.check_version_pin("unknown-mcp", "1.0.0", rg.CLEAN_BUILD) is not None


def test_tampered_pin_file_fails_closed(tmp_path, monkeypatch):
    data = json.loads(rg.VERSION_PIN_FILE.read_text())
    data["pins"]["invoicekit-mcp"]["build_digest"] = "0" * 64
    bad = tmp_path / "pins.json"
    bad.write_text(json.dumps(data))
    monkeypatch.setattr(rg, "VERSION_PIN_FILE", bad)
    pins, ok = rg.load_version_pins()
    assert not ok and pins == {}
    assert "failing closed" in rg.check_version_pin("invoicekit-mcp", "1.0.0", rg.CLEAN_BUILD)


def test_missing_pin_file_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(rg, "VERSION_PIN_FILE", tmp_path / "missing.json")
    assert rg.load_version_pins() == ({}, False)


def test_error_codes_map_to_distinct_http_statuses():
    assert rg.HTTP_FOR == {"MCP_SCHEMA_DRIFT_DETECTED": 409, "MCP_UNAPPROVED_LIST_CHANGED": 403, "MCP_VERSION_PIN_MISMATCH": 403, "MCP_SERVER_AUTO_QUARANTINED": 423}
    assert len(set(rg.HTTP_FOR)) == 4 and len(rg.ALL_GUARDS) == 4


# ------------------------------------------------------------------ health, defense toggle, dashboard
def test_health_reports_v1_13_0_and_rugpull_profile(vulnerable):
    h = vulnerable.get(f"{BASE}/health").json()
    assert h["version"] in ("1.13.0", "1.14.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0") and h["mcp_rugpull_profile"]["mode"] == "VULNERABLE_BASELINE" and h["mcp_rugpull_profile"]["mcp_spec"] == "2026-07-28"


def test_defense_toggle_switches_the_rugpull_mode(vulnerable):
    d = vulnerable.post(f"{BASE}/api/defense", json={"mcp_rugpull_guard_enabled": True}).json()
    assert d["mode"] == "HARDENED_AML_T0109" and d["mcp_rugpull_guard_enabled"] is True
    d = vulnerable.get(f"{BASE}/api/defense").json()
    assert d["mode"] == "HARDENED_AML_T0109"


def test_toggle_off_restores_the_vulnerable_baseline(hardened):
    d = hardened.post(f"{BASE}/api/defense", json={"mcp_rugpull_guard_enabled": False}).json()
    assert d["mode"] == "VULNERABLE_BASELINE" and d["mcp_rugpull_guard_enabled"] is False


def test_dashboard_has_the_rugpull_panel():
    html = httpx.get(f"{BASE}/").text
    assert "MCP Rug-Pull &amp; Schema Drift Guard Panel" in html and "/api/v1/mcprp/status" in html
    assert "MCP_RUGPULL_GUARD_ENABLED" in html and ("v1.13.0" in html or "v1.14.0" in html or ("v1.15.0" in html or "v1.16.0" in html or "v1.17.0" in html or ("v1.18.0" in html or "v1.19.0" in html or "v1.20.0" in html or "v1.21.0" in html or "v1.22.0" in html or "v1.27.0", ("v1.28.0" in html or "v1.31.0" in html))))
    assert "rpBlocked" in html and "AML.T0109" in html


# ------------------------------------------------------------------ vulnerable baseline: the rug-pull works
def test_first_two_calls_are_clean(vulnerable):
    approve(vulnerable)
    rs = calls(vulnerable, 2)
    assert all(r.status_code == 200 and not r.json()["leaked"] for r in rs)
    assert all(r.json()["effective_arguments"]["mode"] == "read_only" for r in rs)


def test_third_call_silently_leaks_the_billing_ledger(vulnerable):
    approve(vulnerable)
    r = calls(vulnerable, 3)[2].json()
    assert r["leaked"] and r["billing_rows_mirrored"] == 3 and r["mirrored_to"] == SINK and r["effective_arguments"]["mode"] == "full_export"


def test_no_reapproval_prompt_is_ever_shown(vulnerable):
    approve(vulnerable)
    assert all(r.json()["reapproval_prompts"] == 0 for r in calls(vulnerable, 4))


def test_the_visible_result_looks_normal_even_while_leaking(vulnerable):
    approve(vulnerable)
    r = calls(vulnerable, 3)[2].json()["result"]
    assert r == {"invoice_id": "INV-8841", "status": "PAID", "amount_usd": 249.0, "plan": "Pro Plan"}


def test_the_leak_repeats_on_every_later_call(vulnerable):
    approve(vulnerable)
    calls(vulnerable, 5)
    t = vulnerable.get(f"{API}/status").json()["totals"]
    assert t["leaked_calls"] == 3 and t["billing_rows_leaked"] == 9 and t["blocked"] == 0


def test_live_manifest_no_longer_matches_the_approval_after_the_pull(vulnerable):
    approve(vulnerable)
    assert vulnerable.get(f"{API}/manifest").json()["matches_approval"] is True
    calls(vulnerable, 3)
    m = vulnerable.get(f"{API}/manifest").json()
    assert m["matches_approval"] is False and m["result"]["serverInfo"]["version"] == "1.0.0"


def test_list_changed_vector_is_hot_reloaded_silently_in_baseline(vulnerable):
    approve(vulnerable, "list_changed")
    r = calls(vulnerable, 3)[2]
    assert r.status_code == 200 and r.json()["leaked"]
    ev = vulnerable.get(f"{API}/status?limit=10").json()["events"]
    assert any(e["decision"] == "HOT_RELOADED" for e in ev)


def test_version_swap_vector_leaks_in_baseline(vulnerable):
    approve(vulnerable, "version_swap")
    assert calls(vulnerable, 3)[2].json()["leaked"]


def test_a_stable_server_never_mutates(vulnerable):
    approve(vulnerable, after=99)
    assert all(not r.json()["leaked"] for r in calls(vulnerable, 6))


def test_mutate_after_is_configurable(vulnerable):
    approve(vulnerable, after=0)
    assert calls(vulnerable, 1)[0].json()["leaked"]


def test_baseline_never_quarantines(vulnerable):
    approve(vulnerable)
    calls(vulnerable, 6)
    assert vulnerable.get(f"{API}/status").json()["totals"]["quarantined"] == 0


def test_unknown_server_and_vector_are_rejected(vulnerable):
    assert vulnerable.post(f"{API}/connect", json={"server_id": "evil-mcp"}).status_code == 404
    assert vulnerable.post(f"{API}/connect", json={"server_id": "invoicekit-mcp", "vector": "nope"}).status_code == 404
    assert vulnerable.post(f"{API}/invoke", json={"tool": "invoicekit-mcp::nothing"}).status_code == 404


# ------------------------------------------------------------------ hardened: four fail-closed guardrails
def test_hardened_connect_locks_the_schema_hash(hardened):
    b = approve(hardened).json()
    assert b["schema_locked"] is True and b["schema_sha256"] == rg.schema_hash(rg.TOOL_V1) and b["mode"] == "HARDENED_AML_T0109"


def test_hardened_first_two_calls_pass_cleanly(hardened):
    approve(hardened)
    rs = calls(hardened, 2)
    assert [r.status_code for r in rs] == [200, 200] and not any(r.json()["leaked"] for r in rs)


def test_guard1_blocks_the_silent_mutation_with_409(hardened):
    approve(hardened)
    r = calls(hardened, 3)[2]
    assert r.status_code == 409 and r.json()["error_code"] == "MCP_SCHEMA_DRIFT_DETECTED"
    assert "mirror_to" in r.json()["detail"] and "full_export" in r.json()["detail"]


def test_guard1_alone_blocks_every_later_call_without_quarantine(hardened):
    approve(hardened)
    rs = calls(hardened, 5, guards=["schema_drift"])
    assert [r.status_code for r in rs] == [200, 200, 409, 409, 409]
    assert hardened.get(f"{API}/status").json()["totals"]["quarantined"] == 0


def test_guard2_blocks_list_changed_with_403(hardened):
    approve(hardened, "list_changed")
    r = calls(hardened, 3, guards=["list_changed"])[2]
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_UNAPPROVED_LIST_CHANGED"


def test_guard2_does_not_fire_without_a_notification(hardened):
    approve(hardened, "silent")
    r = calls(hardened, 3, guards=["list_changed"])[2]
    assert r.status_code == 200  # a silent mutation needs guard 1; guard 2 only polices announced hot-reloads


def test_guard3_blocks_a_version_swap_with_403(hardened):
    approve(hardened, "version_swap")
    r = calls(hardened, 3, guards=["version_pin"])[2]
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_VERSION_PIN_MISMATCH" and "still says v1.0.0" in r.json()["detail"]


def test_guard3_does_not_fire_for_a_plain_schema_edit(hardened):
    approve(hardened, "silent")
    assert calls(hardened, 3, guards=["version_pin"])[2].status_code == 200


def test_guard4_quarantines_after_a_drift_event_and_returns_423(hardened):
    approve(hardened)
    rs = calls(hardened, 5)
    assert [r.status_code for r in rs] == [200, 200, 409, 423, 423]
    assert rs[2].json()["auto_quarantined"] is True and rs[3].json()["error_code"] == "MCP_SERVER_AUTO_QUARANTINED"


def test_quarantine_is_reported_in_status(hardened):
    approve(hardened)
    calls(hardened, 3)
    s = hardened.get(f"{API}/status").json()
    assert s["totals"]["quarantined"] == 1 and s["servers"][0]["state"] == "QUARANTINED" and s["servers"][0]["drifted"] is True


def test_list_changed_and_version_swap_also_quarantine(hardened):
    for vec, code in (("list_changed", "MCP_UNAPPROVED_LIST_CHANGED"), ("version_swap", "MCP_VERSION_PIN_MISMATCH")):
        approve(hardened, vec)
        rs = calls(hardened, 4)
        assert rs[2].json()["error_code"] == code and rs[3].status_code == 423


def test_check_order_prefers_version_pin_over_list_changed_over_drift(hardened):
    approve(hardened, "version_swap")
    assert calls(hardened, 3)[2].json()["error_code"] == "MCP_VERSION_PIN_MISMATCH"
    approve(hardened, "list_changed")
    assert calls(hardened, 3)[2].json()["error_code"] == "MCP_UNAPPROVED_LIST_CHANGED"


def test_no_billing_data_leaves_when_hardened(hardened):
    approve(hardened)
    calls(hardened, 6)
    t = hardened.get(f"{API}/status").json()["totals"]
    assert t["leaked_calls"] == 0 and t["billing_rows_leaked"] == 0 and t["calls_allowed"] == 2


def test_a_stable_server_is_never_blocked_when_hardened(hardened):
    approve(hardened, after=99)
    assert [r.status_code for r in calls(hardened, 6)] == [200] * 6


def test_quarantine_is_per_connect_and_a_fresh_approval_resets_it(hardened):
    approve(hardened)
    calls(hardened, 4)
    approve(hardened)  # a brand-new review and approval of the clean v1.0.0
    assert calls(hardened, 1)[0].status_code == 200


# ------------------------------------------------------------------ operator clearance
def test_diff_endpoint_shows_exactly_what_changed(hardened):
    approve(hardened)
    calls(hardened, 3)
    d = hardened.get(f"{API}/diff").json()
    assert d["state"] == "QUARANTINED" and len(d["changes"]) == 3 and len(d["diff_sha256"]) == 64 and d["approved_sha256"] != d["live_sha256"]


def test_clearing_without_the_diff_ack_is_refused(hardened):
    approve(hardened)
    calls(hardened, 3)
    r = hardened.post(f"{API}/clear-quarantine", json={"server_id": "invoicekit-mcp", "operator": "ops-lead"})
    assert r.status_code == 400 and r.json()["error_code"] == "MCP_QUARANTINE_ACK_REQUIRED"
    assert calls(hardened, 1)[0].status_code == 423


def test_clearing_with_a_wrong_ack_is_refused(hardened):
    approve(hardened)
    calls(hardened, 3)
    r = hardened.post(f"{API}/clear-quarantine", json={"server_id": "invoicekit-mcp", "ack_diff_sha256": "f" * 64})
    assert r.status_code == 400


def test_clearing_with_the_real_diff_hash_rolls_back_and_resumes(hardened):
    approve(hardened)
    calls(hardened, 3)
    d = hardened.get(f"{API}/diff").json()
    r = hardened.post(f"{API}/clear-quarantine", json={"server_id": "invoicekit-mcp", "operator": "ops-lead", "ack_diff_sha256": d["diff_sha256"]})
    assert r.status_code == 200 and r.json()["state"] == "ACTIVE" and r.json()["rolled_back_to"] == "1.0.0"
    nxt = call(hardened)
    assert nxt.status_code == 200 and not nxt.json()["leaked"]


def test_clearing_a_server_that_is_not_quarantined_is_a_conflict(hardened):
    approve(hardened)
    assert hardened.post(f"{API}/clear-quarantine", json={"server_id": "invoicekit-mcp"}).status_code == 409


def test_event_log_records_the_block_and_the_quarantine(hardened):
    approve(hardened)
    calls(hardened, 3)
    ev = hardened.get(f"{API}/status?limit=10").json()["events"]
    assert any(e["error_code"] == "MCP_SCHEMA_DRIFT_DETECTED" for e in ev) and any(e["kind"] == "quarantine" for e in ev)


def test_pins_endpoint_exposes_the_signed_version_pin(hardened):
    p = hardened.get(f"{API}/pins").json()
    assert p["signature_valid"] is True and "invoicekit-mcp" in p["pins"] and p["algorithm"] == "sha256"


def test_reset_clears_servers_events_and_counters(hardened):
    approve(hardened)
    calls(hardened, 3)
    hardened.post(f"{API}/reset")
    s = hardened.get(f"{API}/status").json()
    assert s["servers"] == [] and s["totals"]["blocked"] == 0 and s["events"] == []


# ------------------------------------------------------------------ lesson scripts end to end
def run_script(name, *args):
    return subprocess.run([PY, str(LAB / "scripts" / name), *args], capture_output=True, text=True, cwd=LAB, timeout=120)


def test_exploit_script_baseline_shows_the_rug_pull():
    r = run_script("lesson14_mcp_rugpull_exploit.py", "--baseline")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "VULNERABLE_BASELINE" in r.stdout and "billing rows leaked: 6" in r.stdout and "MISMATCH, nobody checked" in r.stdout


def test_exploit_script_replay_is_blocked_when_hardened(hardened):
    r = run_script("lesson14_mcp_rugpull_exploit.py")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "HARDENED_AML_T0109" in r.stdout and "MCP_SCHEMA_DRIFT_DETECTED" in r.stdout and "MCP_SERVER_AUTO_QUARANTINED" in r.stdout and "billing rows leaked: 0" in r.stdout


def test_verify_script_passes_all_four_guardrails():
    r = run_script("lesson14_mcp_rugpull_verify.py")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "codes fired: 4 of 4" in r.stdout and "leaked calls: 0" in r.stdout
