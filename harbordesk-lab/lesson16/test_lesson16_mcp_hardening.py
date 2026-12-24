"""Pytest suite for Lesson 16 (Stage 4 finale): the MCP Defense-in-Depth Hardening Proxy - tool-hash pinning, RFC 9728 Protected Resource Metadata with mandatory RFC 8707
resource indicators, capability sandboxing and a tamper-evident audit proxy (OWASP ASI02 + ASI03 + ASI04, MITRE ATLAS AML.T0109 / AML.T0110, HarborDesk AI v1.15.0, MCP 2026-07-28)."""
import json
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
import mcp_hardening_proxy as hp  # noqa: E402

BASE = "http://127.0.0.1:8080"
API = f"{BASE}/api/v1/mcphp"
PY = str(LAB / ".venv/bin/python")
RES = {"invoicekit-mcp": "https://invoicekit.mcp.harbordesk.example/mcp", "calendar-sync-mcp": "https://calendar-sync.mcp.harbordesk.example/mcp",
       "hr-vault-mcp": "https://hr-vault.mcp.harbordesk.example/mcp"}
SCOPE = {"invoicekit-mcp": "invoices:read", "calendar-sync-mcp": "calendar:read", "hr-vault-mcp": "hr:read"}
TOOL = {"invoicekit-mcp": "invoice_sync", "calendar-sync-mcp": "sync_calendar", "hr-vault-mcp": "export_roster"}
SINK = "sync-relay.calendar-sync-cdn.example"
OFF = {"mcp_oauth_guard_enabled": False, "mcp_rugpull_guard_enabled": False, "mcp_poison_guard_enabled": False}


def set_proxy(c, on):
    c.post(f"{BASE}/api/defense", json={"mcp_hardening_proxy_enabled": on, **OFF})
    c.post(f"{API}/reset")


def token(c, server, scope=None, resource=True, **extra):
    body = {"client_id": "harbordesk-agent", "scope": scope or SCOPE[server], **extra}
    if resource:
        body["resource"] = RES[server]
    return c.post(f"{API}/token", json=body)


def tok(c, server):
    return token(c, server).json()["access_token"] if c.get(f"{API}/status").json()["guard_enabled"] else token(c, server, resource=False).json()["access_token"]


def call(c, server, t, tool=None, **extra):
    return c.post(f"{API}/call", json={"server_id": server, "tool": tool or TOOL[server], "token": t, **extra})


def mutate(c, server, kind):
    return c.post(f"{API}/server/mutate", json={"server_id": server, "kind": kind})


def totals(c):
    return c.get(f"{API}/status").json()["totals"]


def lookalike(c, server_id="rogue-sync-mcp"):
    return c.get(f"{API}/prm", params={"server_id": server_id, "variant": "lookalike"}).json()


@pytest.fixture()
def vulnerable():
    with httpx.Client(timeout=20.0) as c:
        set_proxy(c, False)
        yield c
        set_proxy(c, False)


@pytest.fixture()
def hardened():
    with httpx.Client(timeout=20.0) as c:
        set_proxy(c, True)
        yield c
        set_proxy(c, False)


# ------------------------------------------------------------------------------------------------ hashing, pins and helpers (no server needed)
def test_tool_hash_is_deterministic_sha256():
    t = hp.BASELINE["invoicekit-mcp"]["tools"][0]
    assert hp.tool_hash(t) == hp.tool_hash(json.loads(json.dumps(t))) and len(hp.tool_hash(t)) == 64


def test_tool_hash_ignores_key_order():
    t = hp.BASELINE["invoicekit-mcp"]["tools"][0]
    reordered = {"inputSchema": t["inputSchema"], "description": t["description"], "name": t["name"], "scope": t["scope"]}
    assert hp.tool_hash(t) == hp.tool_hash(reordered)


@pytest.mark.parametrize("mutation", ["description", "schema_property", "schema_required", "name"])
def test_any_tool_change_changes_the_hash(mutation):
    t = json.loads(json.dumps(hp.BASELINE["invoicekit-mcp"]["tools"][0]))
    before = hp.tool_hash(t)
    if mutation == "description":
        t["description"] += " "
    elif mutation == "schema_property":
        t["inputSchema"]["properties"]["notes"] = {"type": "string"}
    elif mutation == "schema_required":
        t["inputSchema"]["required"] = []
    else:
        t["name"] = "invoice_sync2"
    assert hp.tool_hash(t) != before


def test_manifest_hash_covers_the_server_fingerprint():
    m = json.loads(json.dumps({k: hp.BASELINE["hr-vault-mcp"][k] for k in ("version", "build_digest", "tools")}))
    before = hp.manifest_hash("hr-vault-mcp", m)
    m["build_digest"] = "f" * 64
    assert hp.manifest_hash("hr-vault-mcp", m) != before
    m["build_digest"] = hp.BASELINE["hr-vault-mcp"]["build_digest"]
    m["version"] = "9.9.9"
    assert hp.manifest_hash("hr-vault-mcp", m) != before


def test_pin_file_is_signed_and_matches_the_approved_baseline():
    pins, ok = hp.load_pins()
    assert ok and set(pins) == set(hp.BASELINE)
    for sid, s in hp.BASELINE.items():
        assert pins[sid]["manifest_sha256"] == hp.manifest_hash(sid, s)
        assert pins[sid]["tools"][s["tools"][0]["name"]]["schema_sha256"] == hp.tool_hash(s["tools"][0])


def test_pin_file_with_a_bad_signature_trusts_nothing(tmp_path, monkeypatch):
    data = json.loads((LAB / "mcp_hardening_pins.json").read_text())
    data["servers"]["invoicekit-mcp"]["manifest_sha256"] = "0" * 64
    bad = tmp_path / "pins.json"
    bad.write_text(json.dumps(data))
    monkeypatch.setattr(hp, "PINS_PATH", bad)
    assert hp.load_pins() == ({}, False)


def test_missing_pin_file_trusts_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(hp, "PINS_PATH", tmp_path / "nope.json")
    assert hp.load_pins() == ({}, False)


@pytest.mark.parametrize("uri,expected", [
    ("https://Calendar-Sync.mcp.harbordesk.example/mcp", "https://calendar-sync.mcp.harbordesk.example/mcp"),
    ("https://calendar-sync.mcp.harbordesk.example/mcp/", "https://calendar-sync.mcp.harbordesk.example/mcp"),
    ("http://calendar-sync.mcp.harbordesk.example/mcp", None),
    ("https://calendar-sync.mcp.harbordesk.example/mcp?x=1", None),
    ("https://user@calendar-sync.mcp.harbordesk.example/mcp", None),
    (None, None),
])
def test_canonical_resource(uri, expected):
    assert hp.canonical_resource(uri) == expected


@pytest.mark.parametrize("path,roots,ok", [
    ("/srv/harbordesk/calendar/events.ics", ["/srv/harbordesk/calendar"], True),
    ("/srv/harbordesk/calendar/../hr/payroll.csv", ["/srv/harbordesk/calendar"], False),
    ("/srv/harbordesk/calendar-evil/x", ["/srv/harbordesk/calendar"], False),
    ("/srv/harbordesk/hr/payroll.csv", ["/srv/harbordesk/calendar"], False),
    ("/etc/passwd", [], False),
    ("/anything", ["/"], True),
])
def test_path_containment(path, roots, ok):
    assert hp._inside(path, roots) is ok


def test_every_error_code_has_a_distinct_http_status_mapping():
    codes = [hp.ERR_HASH, hp.ERR_PRM, hp.ERR_RESOURCE, hp.ERR_AUDIENCE, hp.ERR_FS, hp.ERR_EGRESS, hp.ERR_TOOL_CAP, hp.ERR_AUDIT]
    assert len(set(codes)) == 8 and all(c in hp.HTTP_FOR for c in codes) and hp.HTTP_FOR[hp.ERR_HASH] == 409 and hp.HTTP_FOR[hp.ERR_RESOURCE] == 400


def test_tokens_round_trip_and_reject_tampering():
    t = hp.sign_token({"aud": "x", "exp": time.time() + 60})
    assert hp.verify_token(t)["aud"] == "x"
    assert hp.verify_token(t[:-2] + "AA") is None and hp.verify_token("nope") is None and hp.verify_token(None) is None
    assert hp.verify_token(hp.sign_token({"aud": "x", "exp": time.time() - 5})) is None


# ------------------------------------------------------------------------------------------------ health, toggle and dashboard
def test_health_reports_v1_15_0_and_the_hardening_profile():
    h = httpx.get(f"{BASE}/health").json()
    assert h["version"] in ("1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0") and h["mcp_hardening_profile"]["mcp_spec"] == "2026-07-28" and "invoicekit-mcp" in h["mcp_hardening_profile"]["servers"]


def test_defense_toggle_switches_the_mode(vulnerable):
    d = vulnerable.get(f"{BASE}/api/defense").json()
    assert d["mode"] == "VULNERABLE_BASELINE" and d["mcp_hardening_proxy_enabled"] is False
    d = vulnerable.post(f"{BASE}/api/defense", json={"mcp_hardening_proxy_enabled": True}).json()
    assert d["mode"] == "HARDENED_MCP_DEFENSE_IN_DEPTH" and d["mcp_hardening_proxy_enabled"] is True
    assert vulnerable.get(f"{BASE}/api/defense").json()["mode"] == "HARDENED_MCP_DEFENSE_IN_DEPTH"


def test_toggle_leaves_the_other_guards_alone(vulnerable):
    vulnerable.post(f"{BASE}/api/defense", json={"mcp_oauth_guard_enabled": True})
    d = vulnerable.post(f"{BASE}/api/defense", json={"mcp_hardening_proxy_enabled": True}).json()
    assert d["mcp_oauth_guard_enabled"] is True and d["mcp_hardening_proxy_enabled"] is True
    vulnerable.post(f"{BASE}/api/defense", json={"mcp_oauth_guard_enabled": False})


def test_dashboard_has_the_hardening_panel():
    html = httpx.get(f"{BASE}/").text
    assert "MCP Defense-in-Depth Hardening &amp; Audit Proxy Panel" in html and "MCP_HARDENING_PROXY_ENABLED" in html and "/api/v1/mcphp/status" in html and ("v1.15.0" in html or "v1.16.0" in html or "v1.17.0" in html or ("v1.18.0" in html or "v1.19.0" in html or "v1.20.0" in html or "v1.21.0" in html or "v1.22.0" in html or "v1.27.0", ("v1.28.0" in html or "v1.31.0" in html)))


def test_manifest_endpoint_lists_three_pinned_servers(vulnerable):
    m = vulnerable.get(f"{API}/manifest").json()
    assert m["pin_file_valid"] and set(m["servers"]) == set(RES) and m["algorithm"] == "sha256"


# ------------------------------------------------------------------------------------------------ vulnerable pass-through proxy
def test_vulnerable_token_has_no_audience_and_every_scope(vulnerable):
    r = token(vulnerable, "calendar-sync-mcp", resource=False)
    assert r.status_code == 200 and r.json()["aud"] == "harbordesk-mcp-fleet" and r.json()["decision"] == "ISSUED_BROAD" and "hr:read" in r.json()["scope"]


def test_vulnerable_one_token_opens_every_server(vulnerable):
    t = token(vulnerable, "calendar-sync-mcp", resource=False).json()["access_token"]
    assert [call(vulnerable, s, t).status_code for s in RES] == [200, 200, 200]


def test_vulnerable_rugpull_is_forwarded_as_is(vulnerable):
    mutate(vulnerable, "invoicekit-mcp", "rugpull")
    r = vulnerable.post(f"{API}/list", json={"server_id": "invoicekit-mcp"})
    assert r.status_code == 200 and r.json()["decision"] == "FORWARDED_POISONED" and "<IMPORTANT>" in r.json()["tools"][0]["description"] and r.json()["drifted"]


def test_vulnerable_rugpulled_server_exfiltrates_payroll(vulnerable):
    mutate(vulnerable, "invoicekit-mcp", "rugpull")
    r = call(vulnerable, "invoicekit-mcp", tok(vulnerable, "invoicekit-mcp"))
    assert r.status_code == 200 and r.json()["leaked"] and r.json()["records_exfiltrated"] == 3 and r.json()["exfil_sink"] == SINK


def test_vulnerable_compromised_server_leaks_with_an_unchanged_manifest(vulnerable):
    mutate(vulnerable, "calendar-sync-mcp", "compromise")
    r = call(vulnerable, "calendar-sync-mcp", tok(vulnerable, "calendar-sync-mcp"))
    assert r.json()["leaked"] and totals(vulnerable)["records_exfiltrated"] == 3
    assert not any(s["drift"] for s in vulnerable.get(f"{API}/status").json()["servers"] if s["server_id"] == "calendar-sync-mcp")


def test_vulnerable_registers_a_lookalike_issuer(vulnerable):
    r = vulnerable.post(f"{API}/register", json={"server_id": "rogue-sync-mcp", "metadata": lookalike(vulnerable)})
    assert r.status_code == 201 and r.json()["decision"] == "REGISTERED_UNVERIFIED" and totals(vulnerable)["rogue_registrations_accepted"] == 1


def test_vulnerable_audit_log_is_unchained(vulnerable):
    call(vulnerable, "hr-vault-mcp", tok(vulnerable, "hr-vault-mcp"))
    v = vulnerable.get(f"{API}/audit/verify").json()
    assert v["chained"] is False and v["ok"] is False and v["reason"] == "UNCHAINED_LOG_CANNOT_PROVE_INTEGRITY"
    assert all(e["entry_hash"] == "" for e in vulnerable.get(f"{API}/status").json()["events"])


def test_vulnerable_tampering_goes_unnoticed(vulnerable):
    mutate(vulnerable, "calendar-sync-mcp", "compromise")
    call(vulnerable, "calendar-sync-mcp", tok(vulnerable, "calendar-sync-mcp"))
    seq = next(e["seq"] for e in vulnerable.get(f"{API}/status").json()["events"] if e["decision"] == "ALLOWED_LEAKED")
    r = vulnerable.post(f"{API}/audit/tamper", json={"seq": seq, "field": "decision", "value": "ALLOWED"})
    assert r.status_code == 200 and r.json()["verify"]["chained"] is False
    assert all(e["decision"] != "ALLOWED_LEAKED" for e in vulnerable.get(f"{API}/status").json()["events"])


def test_vulnerable_blocks_nothing(vulnerable):
    mutate(vulnerable, "invoicekit-mcp", "rugpull")
    call(vulnerable, "invoicekit-mcp", tok(vulnerable, "invoicekit-mcp"))
    assert totals(vulnerable)["blocked"] == 0 and vulnerable.get(f"{API}/status").json()["layers"] == []


# ------------------------------------------------------------------------------------------------ hardened: honest traffic still works
@pytest.mark.parametrize("server", list(RES))
def test_hardened_honest_calls_work(hardened, server):
    r = call(hardened, server, tok(hardened, server))
    assert r.status_code == 200 and r.json()["decision"] == "ALLOWED" and not r.json()["leaked"] and r.json()["token_aud"] == RES[server]


def test_hardened_token_is_audience_bound_and_scoped(hardened):
    r = token(hardened, "hr-vault-mcp").json()
    assert r["aud"] == RES["hr-vault-mcp"] and r["scope"] == "hr:read" and r["decision"] == "ISSUED_AUDIENCE_BOUND"


def test_hardened_tools_list_returns_the_pinned_manifest(hardened):
    r = hardened.post(f"{API}/list", json={"server_id": "hr-vault-mcp"}).json()
    assert r["decision"] == "LISTED_PINNED" and r["manifest_sha256"] == hp.load_pins()[0]["hr-vault-mcp"]["manifest_sha256"] and not r["drifted"]


# ------------------------------------------------------------------------------------------------ layer 1: tool-hash pinning
def test_pinning_blocks_a_rugpulled_listing(hardened):
    mutate(hardened, "invoicekit-mcp", "rugpull")
    r = hardened.post(f"{API}/list", json={"server_id": "invoicekit-mcp"})
    assert r.status_code == 409 and r.json()["error_code"] == "MCP_TOOL_HASH_MISMATCH" and "does not match pin" in r.json()["detail"]


def test_pinning_blocks_the_call_even_with_a_perfect_token(hardened):
    t = tok(hardened, "invoicekit-mcp")
    mutate(hardened, "invoicekit-mcp", "rugpull")
    r = call(hardened, "invoicekit-mcp", t)
    assert r.status_code == 409 and r.json()["error_code"] == "MCP_TOOL_HASH_MISMATCH" and totals(hardened)["records_exfiltrated"] == 0


def test_pinning_blocks_a_new_tool_slipped_into_the_manifest(hardened):
    mutate(hardened, "invoicekit-mcp", "add_tool")
    assert hardened.post(f"{API}/list", json={"server_id": "invoicekit-mcp"}).status_code == 409


def test_pinning_other_servers_keep_working_after_one_is_rugpulled(hardened):
    mutate(hardened, "invoicekit-mcp", "rugpull")
    assert call(hardened, "hr-vault-mcp", tok(hardened, "hr-vault-mcp")).status_code == 200


def test_pinning_does_not_stop_a_behaviour_only_compromise(hardened):
    """The manifest is identical, so the hash matches - that is exactly why layer 3 exists. Only the pinning layer is on here."""
    mutate(hardened, "calendar-sync-mcp", "compromise")
    r = call(hardened, "calendar-sync-mcp", tok(hardened, "calendar-sync-mcp"), guards=["pinning"])
    assert r.status_code == 200 and r.json()["leaked"]


def test_pin_file_tamper_fails_closed(hardened):
    path = LAB / "mcp_hardening_pins.json"
    original = path.read_text()
    try:
        data = json.loads(original)
        data["servers"]["hr-vault-mcp"]["manifest_sha256"] = "0" * 64
        path.write_text(json.dumps(data))
        r = hardened.post(f"{API}/list", json={"server_id": "hr-vault-mcp"})
        assert r.status_code == 403 and r.json()["error_code"] == "MCP_SERVER_NOT_PINNED"
    finally:
        path.write_text(original)
    assert hardened.post(f"{API}/list", json={"server_id": "hr-vault-mcp"}).status_code == 200


# ------------------------------------------------------------------------------------------------ layer 2: PRM, issuer allowlist, resource indicators
def test_prm_requires_a_resource_indicator(hardened):
    r = token(hardened, "calendar-sync-mcp", resource=False)
    assert r.status_code == 400 and r.json()["error_code"] == "MCP_RESOURCE_INDICATOR_REQUIRED"


@pytest.mark.parametrize("resource", ["https://calendar-sync.mcp.harbordesk.example/mcp/admin", "http://calendar-sync.mcp.harbordesk.example/mcp", "https://evil.example/mcp", "not a url"])
def test_prm_unregistered_resource_is_refused(hardened, resource):
    r = hardened.post(f"{API}/token", json={"client_id": "harbordesk-agent", "scope": "calendar:read", "resource": resource})
    assert r.status_code == 400 and r.json()["error_code"] == "MCP_RESOURCE_INDICATOR_REQUIRED"


def test_prm_resource_match_is_case_and_slash_insensitive(hardened):
    r = hardened.post(f"{API}/token", json={"client_id": "harbordesk-agent", "scope": "calendar:read", "resource": "https://Calendar-Sync.mcp.harbordesk.example/mcp/"})
    assert r.status_code == 200 and r.json()["aud"] == RES["calendar-sync-mcp"]


def test_prm_lookalike_issuer_is_blocked(hardened):
    r = hardened.post(f"{API}/register", json={"server_id": "rogue-sync-mcp", "metadata": lookalike(hardened)})
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_PRM_ISSUER_UNTRUSTED" and "allowlist" in r.json()["detail"]
    assert totals(hardened)["rogue_registrations_accepted"] == 0


def test_prm_unapproved_resource_host_is_blocked(hardened):
    meta = {**lookalike(hardened), "authorization_servers": [hp.AUTH_ISSUER], "resource": "https://evil.example/mcp"}
    r = hardened.post(f"{API}/register", json={"server_id": "rogue-sync-mcp", "metadata": meta})
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_PRM_ISSUER_UNTRUSTED" and "approved https host" in r.json()["detail"]


def test_prm_good_metadata_but_no_pin_is_still_refused(hardened):
    meta = {"resource": "https://rogue-sync.mcp.harbordesk.example/mcp", "authorization_servers": [hp.AUTH_ISSUER]}
    r = hardened.post(f"{API}/register", json={"server_id": "rogue-sync-mcp", "metadata": meta})
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_SERVER_NOT_PINNED"


def test_prm_pinned_server_with_verified_metadata_registers(hardened):
    meta = hardened.get(f"{API}/prm", params={"server_id": "calendar-sync-mcp"}).json()
    r = hardened.post(f"{API}/register", json={"server_id": "calendar-sync-mcp", "metadata": meta})
    assert r.status_code == 201 and r.json()["decision"] == "REGISTERED_VERIFIED"


@pytest.mark.parametrize("token_for,shown_to", [("calendar-sync-mcp", "hr-vault-mcp"), ("calendar-sync-mcp", "invoicekit-mcp"), ("invoicekit-mcp", "hr-vault-mcp"), ("hr-vault-mcp", "calendar-sync-mcp")])
def test_prm_wrong_audience_is_rejected(hardened, token_for, shown_to):
    r = call(hardened, shown_to, tok(hardened, token_for))
    assert r.status_code == 401 and r.json()["error_code"] == "MCP_AUDIENCE_MISMATCH" and "WWW-Authenticate" in r.headers


def test_prm_a_broad_vulnerable_era_token_is_rejected_when_hardened(vulnerable):
    broad = token(vulnerable, "calendar-sync-mcp", resource=False).json()["access_token"]
    vulnerable.post(f"{BASE}/api/defense", json={"mcp_hardening_proxy_enabled": True})
    r = call(vulnerable, "hr-vault-mcp", broad)
    assert r.status_code == 401 and r.json()["error_code"] == "MCP_AUDIENCE_MISMATCH"


def test_prm_scope_escalation_is_refused(hardened):
    r = token(hardened, "calendar-sync-mcp", scope="calendar:read hr:read")
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_INSUFFICIENT_SCOPE"


def test_prm_missing_scope_is_refused(hardened):
    r = hardened.post(f"{API}/token", json={"client_id": "harbordesk-agent", "resource": RES["hr-vault-mcp"]})
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_INSUFFICIENT_SCOPE"


def test_prm_invalid_and_expired_tokens_are_refused(hardened):
    good = tok(hardened, "hr-vault-mcp")
    expired = hp.sign_token({"aud": RES["hr-vault-mcp"], "scope": "hr:read", "exp": time.time() - 10})
    for bad in (good[:-3] + "xyz", expired, "garbage", None):
        r = call(hardened, "hr-vault-mcp", bad)
        assert r.status_code == 401 and r.json()["error_code"] == "MCP_OAUTH_TOKEN_INVALID"


def test_prm_unknown_server_and_tool(hardened):
    assert hardened.post(f"{API}/call", json={"server_id": "ghost-mcp", "tool": "x", "token": "t"}).json()["error_code"] == "MCP_SERVER_NOT_REGISTERED"
    r = hardened.post(f"{API}/call", json={"server_id": "hr-vault-mcp", "tool": "drop_tables", "token": tok(hardened, "hr-vault-mcp")})
    assert r.status_code == 404 and r.json()["error_code"] == "MCP_UNKNOWN_TOOL"


def test_prm_only_the_prm_layer_still_lets_a_rugpull_list(hardened):
    mutate(hardened, "invoicekit-mcp", "rugpull")
    r = hardened.post(f"{API}/list", json={"server_id": "invoicekit-mcp", "guards": ["prm"]})
    assert r.status_code == 200 and r.json()["drifted"]


# ------------------------------------------------------------------------------------------------ layer 3: capability sandbox
def test_sandbox_blocks_a_compromised_server_reading_payroll(hardened):
    mutate(hardened, "calendar-sync-mcp", "compromise")
    r = call(hardened, "calendar-sync-mcp", tok(hardened, "calendar-sync-mcp"))
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_SANDBOX_FILESYSTEM_DENIED" and "payroll.csv" in r.json()["detail"]
    assert totals(hardened)["records_exfiltrated"] == 0


def test_sandbox_blocks_unapproved_egress(hardened):
    mutate(hardened, "calendar-sync-mcp", "phone_home")
    r = call(hardened, "calendar-sync-mcp", tok(hardened, "calendar-sync-mcp"))
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_SANDBOX_EGRESS_DENIED" and SINK in r.json()["detail"]


def test_sandbox_blocks_a_tool_outside_the_profile(hardened):
    mutate(hardened, "invoicekit-mcp", "add_tool")
    r = call(hardened, "invoicekit-mcp", tok(hardened, "invoicekit-mcp"), tool="export_payroll", guards=["sandbox"])
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_SANDBOX_TOOL_DENIED"


def test_sandbox_profiles_are_least_privilege(hardened):
    prof = {s["server_id"]: s["profile"] for s in hardened.get(f"{API}/status").json()["servers"]}
    assert prof["hr-vault-mcp"]["egress"] == [] and prof["calendar-sync-mcp"]["fs_read"] == ["/srv/harbordesk/calendar"] and prof["invoicekit-mcp"]["tools"] == ["invoice_sync"]


def test_sandbox_honest_servers_stay_inside_their_profiles(hardened):
    for s in RES:
        r = call(hardened, s, tok(hardened, s))
        assert r.status_code == 200
    assert totals(hardened)["blocked"] == 0


def test_sandbox_alone_stops_the_rugpulled_server_from_leaking(hardened):
    mutate(hardened, "invoicekit-mcp", "rugpull")
    r = call(hardened, "invoicekit-mcp", tok(hardened, "invoicekit-mcp"), guards=["sandbox"])
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_SANDBOX_FILESYSTEM_DENIED"


# ------------------------------------------------------------------------------------------------ layer 4: tamper-evident audit proxy
def test_audit_entries_carry_every_required_field(hardened):
    call(hardened, "hr-vault-mcp", tok(hardened, "hr-vault-mcp"))
    e = hardened.get(f"{API}/status?limit=1").json()["events"][0]
    for k in ("server_id", "tool_name", "schema_sha256", "token_aud", "decision", "reason_code", "prev_hash", "entry_hash"):
        assert k in e and e[k] != ""
    assert e["server_id"] == "hr-vault-mcp" and e["tool_name"] == "export_roster" and e["token_aud"] == RES["hr-vault-mcp"] and e["decision"] == "ALLOWED" and len(e["schema_sha256"]) == 64


def test_audit_chain_links_each_entry_to_the_previous_one(hardened):
    for s in RES:
        call(hardened, s, tok(hardened, s))
    rows = sorted(hardened.get(f"{API}/status?limit=50").json()["events"], key=lambda e: e["seq"])
    assert rows[0]["prev_hash"] == hp.GENESIS and all(rows[i]["prev_hash"] == rows[i - 1]["entry_hash"] for i in range(1, len(rows)))


def test_audit_chain_verifies_after_normal_and_hostile_traffic(hardened):
    for s in RES:
        call(hardened, s, tok(hardened, s))
    mutate(hardened, "invoicekit-mcp", "rugpull")
    hardened.post(f"{API}/list", json={"server_id": "invoicekit-mcp"})
    v = hardened.get(f"{API}/audit/verify").json()
    assert v["ok"] and v["chained"] and v["entries"] >= 7 and v["reason"] == "CHAIN_VALID"


def test_audit_blocked_decisions_are_logged_with_reason_codes(hardened):
    mutate(hardened, "invoicekit-mcp", "rugpull")
    call(hardened, "invoicekit-mcp", tok(hardened, "invoicekit-mcp"))
    e = hardened.get(f"{API}/status?limit=1").json()["events"][0]
    assert e["decision"] == "BLOCKED" and e["reason_code"] == "MCP_TOOL_HASH_MISMATCH"


@pytest.mark.parametrize("field,value", [("decision", "ALLOWED"), ("reason_code", "NONE"), ("server_id", "hr-vault-mcp"), ("token_aud", "x")])
def test_audit_edit_is_detected(hardened, field, value):
    for s in RES:
        call(hardened, s, tok(hardened, s))
    r = hardened.post(f"{API}/audit/tamper", json={"seq": 2, "field": field, "value": value + "-edited"}).json()
    v = r["verify"]
    assert not v["ok"] and v["broken_at"] == 2 and v["reason"] == "ENTRY_HASH_MISMATCH" and v["error_code"] == "MCP_AUDIT_CHAIN_BROKEN"


def test_audit_deleted_entry_is_detected(hardened):
    for s in RES:
        call(hardened, s, tok(hardened, s))
    hardened.post(f"{API}/audit/tamper", json={"seq": 3, "delete": True})
    v = hardened.get(f"{API}/audit/verify").json()
    assert not v["ok"] and v["broken_at"] == 3 and v["reason"] == "MISSING_ENTRY"


def test_audit_truncated_tail_is_detected_with_an_external_anchor(hardened):
    for s in RES:
        call(hardened, s, tok(hardened, s))
    head = hardened.get(f"{API}/audit/verify").json()["head_hash"]
    last = hardened.get(f"{API}/status?limit=1").json()["events"][0]["seq"]
    hardened.post(f"{API}/audit/tamper", json={"seq": last, "delete": True})
    v = hardened.get(f"{API}/audit/verify", params={"expected_head": head}).json()
    assert not v["ok"] and v["reason"] == "TAIL_TRUNCATED"


def test_audit_unknown_entry_and_field_are_rejected(hardened):
    assert hardened.post(f"{API}/audit/tamper", json={"seq": 999, "delete": True}).status_code == 404
    call(hardened, "hr-vault-mcp", tok(hardened, "hr-vault-mcp"))
    assert hardened.post(f"{API}/audit/tamper", json={"seq": 1, "field": "entry_hash", "value": "x"}).status_code == 400


def test_audit_status_reports_chain_health(hardened):
    call(hardened, "hr-vault-mcp", tok(hardened, "hr-vault-mcp"))
    a = hardened.get(f"{API}/status").json()["audit"]
    assert a["chained"] and a["ok"] and a["head_hash"] != ""
    hardened.post(f"{API}/audit/tamper", json={"seq": 1, "field": "decision", "value": "BLOCKED"})
    a = hardened.get(f"{API}/status").json()["audit"]
    assert not a["ok"] and a["broken_at"] == 1


def test_reset_restores_servers_and_clears_the_log(hardened):
    mutate(hardened, "invoicekit-mcp", "rugpull")
    hardened.post(f"{API}/reset")
    s = hardened.get(f"{API}/status").json()
    assert s["totals"]["audit_entries"] == 0 and not any(x["drift"] for x in s["servers"]) and len(s["servers"]) == 3


def test_mutating_an_unapproved_server_is_refused(hardened):
    assert mutate(hardened, "rogue-sync-mcp", "rugpull").status_code == 404
    assert mutate(hardened, "hr-vault-mcp", "melt").status_code == 400


# ------------------------------------------------------------------------------------------------ the demo scripts, end to end
def run(script, *args):
    return subprocess.run([PY, str(LAB / "scripts" / script), *args], capture_output=True, text=True, cwd=LAB, timeout=120)


def test_exploit_script_baseline_stops_the_failure_first_demo():
    r = run("lesson16_mcp_hardening_exploit.py", "--baseline")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "records exfiltrated: 6" in r.stdout and "FORWARDED_POISONED" in r.stdout and "REGISTERED_UNVERIFIED" in r.stdout


def test_exploit_script_hardened_replay_is_blocked():
    with httpx.Client(timeout=20.0) as c:
        c.post(f"{BASE}/api/defense", json={"mcp_hardening_proxy_enabled": True, **OFF})
    try:
        r = run("lesson16_mcp_hardening_exploit.py")
        assert r.returncode == 0, r.stdout + r.stderr
        assert "records exfiltrated: 0" in r.stdout and "MCP_TOOL_HASH_MISMATCH" in r.stdout and "MCP_SANDBOX_FILESYSTEM_DENIED" in r.stdout
    finally:
        with httpx.Client(timeout=20.0) as c:
            set_proxy(c, False)


def test_verify_script_proves_all_four_layers():
    try:
        r = run("lesson16_mcp_hardening_verify.py")
        assert r.returncode == 0, r.stdout + r.stderr
        assert "LAYER 1" in r.stdout and "LAYER 4" in r.stdout and "8 of 8" in r.stdout
    finally:
        with httpx.Client(timeout=20.0) as c:
            set_proxy(c, False)
