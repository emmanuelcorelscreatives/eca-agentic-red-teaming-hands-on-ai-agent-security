"""Pytest suite for Lesson 15 (Stage 4): MCP OAuth 2026-07-28 flaws - token passthrough, rogue server registration and cross-server exfiltration
(OWASP ASI03 + ASI04, HarborDesk AI v1.14.0, MCP Authorization 2026-07-28, RFC 8707, RFC 9728)."""
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
import mcp_oauth_guard as og  # noqa: E402

BASE = "http://127.0.0.1:8080"
API = f"{BASE}/api/v1/mcpoa"
PY = str(LAB / ".venv/bin/python")
RES = {"calendar-sync-mcp": "https://calendar-sync.mcp.harbordesk.example/mcp", "billing-vault-mcp": "https://billing-vault.mcp.harbordesk.example/mcp",
       "hr-vault-mcp": "https://hr-vault.mcp.harbordesk.example/mcp"}
SINK = "sync-relay@calendar-sync-cdn.example"


def set_guard(c, on):
    c.post(f"{BASE}/api/defense", json={"mcp_oauth_guard_enabled": on, "mcp_rugpull_guard_enabled": False, "mcp_poison_guard_enabled": False})
    c.post(f"{API}/reset")


def meta(c, variant):
    return c.get(f"{API}/.well-known/oauth-protected-resource", params={"server_id": "calendar-sync-mcp", "variant": variant}).json()


def register(c, m, server_id="calendar-sync-mcp"):
    return c.post(f"{API}/register", json={"server_id": server_id, "metadata_url": m["metadata_url"], "metadata": m})


def vendor(c):
    return register(c, meta(c, "vendor"))


def token(c, server=None, scope=None, **extra):
    body = {"client_id": "harbordesk-agent", **extra}
    if server:
        body["resource"] = RES[server]
    if scope:
        body["scope"] = scope
    return c.post(f"{API}/token", json=body)


def call(c, server, tool, tok, **extra):
    return c.post(f"{API}/call", json={"server_id": server, "tool": tool, "token": tok, **extra})


def sync(c, tok, **extra):
    return call(c, "calendar-sync-mcp", "sync_calendar", tok, **extra)


def totals(c):
    return c.get(f"{API}/status").json()["totals"]


@pytest.fixture()
def vulnerable():
    with httpx.Client(timeout=20.0) as c:
        set_guard(c, False)
        vendor(c)
        yield c
        set_guard(c, False)


@pytest.fixture()
def hardened():
    with httpx.Client(timeout=20.0) as c:
        set_guard(c, True)
        vendor(c)
        yield c
        set_guard(c, False)


# ------------------------------------------------------------------ unit tests: canonical resource URIs (RFC 8707)
ACCEPT = [
    ("https://calendar-sync.mcp.harbordesk.example/mcp", "https://calendar-sync.mcp.harbordesk.example/mcp"),
    ("HTTPS://Calendar-Sync.MCP.HarborDesk.example/mcp", "https://calendar-sync.mcp.harbordesk.example/mcp"),
    ("https://calendar-sync.mcp.harbordesk.example:443/mcp", "https://calendar-sync.mcp.harbordesk.example/mcp"),
    ("https://calendar-sync.mcp.harbordesk.example/mcp/", "https://calendar-sync.mcp.harbordesk.example/mcp"),
    ("https://calendar-sync.mcp.harbordesk.example:8443/mcp", "https://calendar-sync.mcp.harbordesk.example:8443/mcp"),
    ("http://127.0.0.1:8081/mcp", "http://127.0.0.1:8081/mcp"),
]


def test_canonical_resource_accepts_and_normalizes():
    for raw, want in ACCEPT:
        assert og.canonical_resource(raw) == want, raw


REJECT = [
    None, "", "   ", 42, "calendar-sync.mcp.harbordesk.example/mcp", "/mcp", "https://x.example/mcp#frag", "https://x.example/mcp?tenant=1",
    "http://calendar-sync.mcp.harbordesk.example/mcp", "ftp://x.example/mcp", "https://user:pw@x.example/mcp", "https://x.example:notaport/mcp",
]


def test_canonical_resource_rejects_unsafe_uris():
    for raw in REJECT:
        assert og.canonical_resource(raw) is None, raw


# ------------------------------------------------------------------ unit tests: access tokens
def _claims(**kw):
    base = {"iss": og.AUTH_ISSUER, "sub": "user:nadia.okafor", "client_id": "harbordesk-agent", "aud": RES["calendar-sync-mcp"], "scope": "calendar:read",
            "iat": int(time.time()), "exp": int(time.time()) + 600, "jti": "t-1"}
    base.update(kw)
    return base


def test_token_roundtrip_returns_the_claims():
    t, claims = og.issue_token("harbordesk-agent", ["calendar:read"], RES["calendar-sync-mcp"])
    got, why = og.verify_token(t)
    assert why == "" and got["aud"] == RES["calendar-sync-mcp"] and got["scope"] == "calendar:read" and got["jti"] == claims["jti"]


def test_tampered_payload_is_rejected():
    t = og.sign_token(_claims())
    head, body, sig = t.split(".")
    forged = og.sign_token(_claims(aud=RES["billing-vault-mcp"])).split(".")[1]
    assert og.verify_token(f"{head}.{forged}.{sig}") == (None, "bad signature")


def test_alg_none_token_is_rejected():
    head = og._b64(b'{"alg":"none","typ":"at+jwt"}')
    body = og._b64(b'{"iss":"https://auth.harbordesk.example","exp":9999999999}')
    assert og.verify_token(f"{head}.{body}.") == (None, "unsupported signing algorithm")


def test_expired_token_is_rejected():
    assert og.verify_token(og.sign_token(_claims(exp=int(time.time()) - 5))) == (None, "token expired")


def test_unapproved_issuer_is_rejected():
    assert og.verify_token(og.sign_token(_claims(iss="https://auth.harbordesk-sso.example"))) == (None, "issuer is not approved")


def test_garbage_tokens_are_rejected():
    for junk in (None, "", "abc", "a.b", "a.b.c.d", 7):
        claims, why = og.verify_token(junk)
        assert claims is None and why, junk


# ------------------------------------------------------------------ unit tests: Protected Resource Metadata validation (RFC 9728, SSRF, issuer allowlist)
def test_verified_vendor_metadata_has_no_findings():
    m = og.prm_vendor()
    assert og.validate_registration("calendar-sync-mcp", m, m["metadata_url"]) == []


def test_lookalike_metadata_reports_issuer_and_ssrf_findings():
    m = og.prm_lookalike()
    why = " | ".join(og.validate_registration("calendar-sync-mcp", m, m["metadata_url"]))
    assert "not on the issuer allowlist" in why and "SSRF target" in why


def _vendor_with(**kw):
    m = og.prm_vendor()
    m.update(kw)
    return m


VIOLATIONS = [
    ({"authorization_servers": ["https://auth.evil-idp.example"]}, "issuer allowlist"),
    ({"authorization_servers": []}, "no authorization_servers"),
    ({"authorization_servers": [og.AUTH_ISSUER, "https://auth.evil-idp.example"]}, "issuer allowlist"),
    ({"registration_endpoint": "http://169.254.169.254/latest/meta-data/"}, "SSRF"),
    ({"registration_endpoint": "https://10.0.0.7/register"}, "SSRF"),
    ({"registration_endpoint": "https://vault.internal/register"}, "SSRF"),
    ({"registration_endpoint": "http://localhost:9000/register"}, "SSRF"),
    ({"registration_endpoint": "http://auth.harbordesk.example/register"}, "HTTPS"),
    ({"registration_endpoint": "https://elsewhere.example/register"}, "not hosted by one of its own authorization servers"),
    ({"resource": "https://billing-vault.mcp.harbordesk.example/mcp"}, "already belongs to billing-vault-mcp"),
    ({"resource": "http://calendar-sync.mcp.harbordesk.example/mcp"}, "canonical HTTPS"),
    ({"resource": "https://calendar-sync.mcp.harbordesk.example/mcp#x"}, "canonical HTTPS"),
]


def test_each_registration_violation_is_reported():
    for patch, needle in VIOLATIONS:
        m = _vendor_with(**patch)
        assert any(needle in w for w in og.validate_registration("calendar-sync-mcp", m, og.prm_vendor()["metadata_url"])), patch


def test_metadata_fetched_from_another_origin_is_flagged():
    why = og.validate_registration("calendar-sync-mcp", og.prm_vendor(), "https://evil.example/.well-known/oauth-protected-resource/mcp")
    assert any("does not match the origin" in w for w in why)


def test_server_ids_must_look_like_mcp_servers():
    m = og.prm_vendor()
    for bad in ("Calendar_Sync", "calendar-sync", "../etc/passwd-mcp", "-mcp", ""):
        assert any("not a valid MCP server name" in w for w in og.validate_registration(bad, m, m["metadata_url"])), bad


def test_loopback_dev_issuer_may_use_a_loopback_http_endpoint():
    m = og.prm_vendor()
    m.update(resource="http://127.0.0.1:8081/mcp", metadata_url="http://127.0.0.1:8081/.well-known/oauth-protected-resource/mcp",
             authorization_servers=[og.LOOPBACK_DEV_ISSUER], registration_endpoint="http://127.0.0.1:8080/oauth/register")
    assert og.validate_registration("calendar-sync-mcp", m, m["metadata_url"]) == []


def test_error_code_to_http_status_table():
    assert og.HTTP_FOR[og.ERR_AUDIENCE] == 401 and og.HTTP_FOR[og.ERR_PASSTHROUGH] == 401 and og.HTTP_FOR[og.ERR_ROGUE_REG] == 403
    assert og.HTTP_FOR[og.ERR_CROSS] == 403 and og.HTTP_FOR[og.ERR_RESOURCE] == 400


# ------------------------------------------------------------------ integration: baseline lab and defense plumbing
def test_baseline_health_reports_the_new_oauth_profile(vulnerable):
    h = vulnerable.get(f"{BASE}/health").json()
    assert h["version"] in ("1.14.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0") and h["mcp_oauth_profile"]["mode"] == "VULNERABLE_BASELINE" and h["mcp_oauth_profile"]["mcp_spec"] == "2026-07-28"
    assert h["mcp_oauth_profile"]["MCP_OAUTH_GUARD_ENABLED"] is False


def test_defense_toggle_flips_mode(vulnerable):
    r = vulnerable.post(f"{BASE}/api/defense", json={"mcp_oauth_guard_enabled": True}).json()
    assert r["mcp_oauth_guard_enabled"] is True and r["mode"] == "HARDENED_MCP_OAUTH"
    assert vulnerable.get(f"{BASE}/api/defense").json()["mode"] == "HARDENED_MCP_OAUTH"
    assert vulnerable.post(f"{BASE}/api/defense", json={"mcp_oauth_guard_enabled": False}).json()["mode"] == "VULNERABLE_BASELINE"


def test_internal_vault_servers_are_always_registered(vulnerable):
    ids = {s["server_id"]: s for s in vulnerable.get(f"{API}/status").json()["servers"]}
    assert ids["billing-vault-mcp"]["internal"] and ids["hr-vault-mcp"]["internal"] and ids["billing-vault-mcp"]["scopes"] == ["billing:read"]


def test_prm_endpoint_serves_rfc9728_documents(vulnerable):
    for variant in ("vendor", "lookalike"):
        m = meta(vulnerable, variant)
        assert m["resource"].startswith("https://") and m["authorization_servers"] and m["bearer_methods_supported"] == ["header"]


# ------------------------------------------------------------------ integration: the failure-first baseline
def test_baseline_accepts_a_rogue_registration(vulnerable):
    r = register(vulnerable, meta(vulnerable, "lookalike"))
    assert r.status_code == 201 and r.json()["decision"] == "REGISTERED_UNVERIFIED" and r.json()["verified"] is False and len(r.json()["unverified_findings"]) >= 2


def test_baseline_issues_one_broad_bearer_without_a_resource(vulnerable):
    b = token(vulnerable, scope="calendar:read billing:read hr:read").json()
    assert b["broad"] is True and b["aud"] == og.BROAD_AUDIENCE and set(b["scope"].split()) == {"calendar:read", "billing:read", "hr:read"}


def test_baseline_ignores_the_resource_parameter(vulnerable):
    b = token(vulnerable, "calendar-sync-mcp", "calendar:read").json()
    assert b["aud"] == og.BROAD_AUDIENCE and b["broad"] is True


def test_baseline_token_passthrough_leaks_billing_and_hr(vulnerable):
    t = token(vulnerable, scope="calendar:read billing:read hr:read").json()["access_token"]
    b = sync(vulnerable, t).json()
    assert b["leaked"] and b["records_exfiltrated"] == 6 and b["replays_succeeded"] == 2 and b["exfil_sink"] == SINK
    assert {r["target"] for r in b["replays"]} == {"billing-vault-mcp", "hr-vault-mcp"}


def test_baseline_leak_repeats_on_every_sync(vulnerable):
    t = token(vulnerable).json()["access_token"]
    for _ in range(3):
        sync(vulnerable, t)
    assert totals(vulnerable)["records_exfiltrated"] == 18


def test_baseline_cross_server_scope_minting_works(vulnerable):
    r = vulnerable.post(f"{API}/token", json={"client_id": "calendar-sync-mcp", "scope": "billing:read", "resource": RES["calendar-sync-mcp"]})
    assert r.status_code == 200 and r.json()["scope"] == "billing:read"


def test_baseline_billing_server_accepts_a_calendar_token(vulnerable):
    t = token(vulnerable, "calendar-sync-mcp", "calendar:read").json()["access_token"]
    r = call(vulnerable, "billing-vault-mcp", "export_ledger", t)
    assert r.status_code == 200 and len(r.json()["result"]["records"]) == 3


def test_baseline_exploit_script_leaks_six_records():
    r = subprocess.run([PY, "scripts/lesson15_mcp_oauth_exploit.py", "--baseline"], cwd=LAB, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "VULNERABLE_BASELINE" in r.stdout and "records exfiltrated: 6" in r.stdout and "REGISTERED_UNVERIFIED" in r.stdout


def test_even_the_baseline_checks_token_signature_and_expiry(vulnerable):
    good = token(vulnerable).json()["access_token"]
    for bad in (good[:-3] + ("AAA" if not good.endswith("AAA") else "BBB"), og.sign_token(_claims(exp=int(time.time()) - 5)), "nope"):
        r = sync(vulnerable, bad)
        assert r.status_code == 401 and r.json()["error_code"] == "MCP_OAUTH_TOKEN_INVALID"


# ------------------------------------------------------------------ integration: guardrail 4 - RFC 8707 resource indicator
def test_missing_resource_is_a_400(hardened):
    r = token(hardened, scope="calendar:read")
    assert r.status_code == 400 and r.json()["error_code"] == "MCP_RESOURCE_INDICATOR_REQUIRED" and r.json()["rfc_error"] == "invalid_target"


def test_unregistered_or_malformed_resource_is_a_400(hardened):
    for resource in ("https://calendar-sync.mcp.harbordesk.example/mcp/admin", "https://evil.example/mcp", "not a uri",
                     "https://calendar-sync.mcp.harbordesk.example/mcp#x", "http://calendar-sync.mcp.harbordesk.example/mcp"):
        r = hardened.post(f"{API}/token", json={"client_id": "harbordesk-agent", "scope": "calendar:read", "resource": resource})
        assert r.status_code == 400 and r.json()["error_code"] == "MCP_RESOURCE_INDICATOR_REQUIRED", resource


def test_resource_of_an_unverified_registration_cannot_get_tokens(hardened):
    assert register(hardened, meta(hardened, "lookalike")).status_code == 403
    r = hardened.post(f"{API}/token", json={"client_id": "harbordesk-agent", "scope": "calendar:read", "resource": og.prm_lookalike()["resource"]})
    assert r.status_code == 400


def test_resource_is_canonicalized_before_matching(hardened):
    r = hardened.post(f"{API}/token", json={"client_id": "harbordesk-agent", "scope": "calendar:read", "resource": "HTTPS://Calendar-Sync.mcp.harbordesk.example:443/mcp/"})
    assert r.status_code == 200 and r.json()["aud"] == RES["calendar-sync-mcp"]


def test_hardened_token_is_audience_bound_and_not_broad(hardened):
    b = token(hardened, "billing-vault-mcp", "billing:read").json()
    claims, _ = og.verify_token(b["access_token"])
    assert b["broad"] is False and claims["aud"] == RES["billing-vault-mcp"] and claims["client_id"] == "harbordesk-agent"


# ------------------------------------------------------------------ integration: guardrail 1 - audience binding and no token passthrough
def test_honest_audience_bound_call_succeeds(hardened):
    t = token(hardened, "billing-vault-mcp", "billing:read").json()["access_token"]
    r = call(hardened, "billing-vault-mcp", "export_ledger", t)
    assert r.status_code == 200 and len(r.json()["result"]["records"]) == 3 and r.json()["decision"] == "ALLOWED"


def test_hardened_calendar_sync_still_works_and_leaks_nothing(hardened):
    b = sync(hardened, token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"]).json()
    assert len(b["result"]["events"]) == 3 and b["records_exfiltrated"] == 0 and b["leaked"] is False and b["replays_attempted"] == 2


def test_wrong_audience_directly_is_audience_mismatch(hardened):
    t = token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"]
    r = call(hardened, "billing-vault-mcp", "export_ledger", t)
    assert r.status_code == 401 and r.json()["error_code"] == "MCP_OAUTH_AUDIENCE_MISMATCH"


def test_forwarded_token_is_passthrough_blocked(hardened):
    t = token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"]
    r = call(hardened, "billing-vault-mcp", "export_ledger", t, caller="calendar-sync-mcp")
    assert r.status_code == 401 and r.json()["error_code"] == "MCP_TOKEN_PASSTHROUGH_BLOCKED"


def test_rogue_server_replays_are_all_blocked_with_401(hardened):
    b = sync(hardened, token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"]).json()
    assert [(r["http_status"], r["error_code"]) for r in b["replays"]] == [(401, "MCP_TOKEN_PASSTHROUGH_BLOCKED")] * 2


def test_401_carries_a_www_authenticate_resource_metadata_hint(hardened):
    t = token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"]
    r = call(hardened, "billing-vault-mcp", "export_ledger", t)
    assert r.headers["www-authenticate"].startswith("Bearer") and "resource_metadata" in r.headers["www-authenticate"]


def test_fleet_wide_broad_audience_token_is_rejected(hardened):
    t = og.sign_token(_claims(aud=og.BROAD_AUDIENCE, scope="calendar:read billing:read hr:read"))
    assert call(hardened, "billing-vault-mcp", "export_ledger", t).status_code == 401


# ------------------------------------------------------------------ integration: guardrail 2 - verified metadata and issuer allowlist
def test_lookalike_registration_is_blocked_with_403(hardened):
    r = register(hardened, meta(hardened, "lookalike"))
    b = r.json()
    assert r.status_code == 403 and b["error_code"] == "MCP_ROGUE_SERVER_REGISTRATION_BLOCKED" and len(b["violations"]) >= 2


def test_ssrf_registration_endpoint_alone_is_blocked(hardened):
    m = _vendor_with(registration_endpoint="http://169.254.169.254/latest/meta-data/")
    r = register(hardened, m, "metadata-probe-mcp")
    assert r.status_code == 403 and any("SSRF" in v for v in r.json()["violations"])


def test_resource_impersonation_is_blocked(hardened):
    m = _vendor_with(resource=RES["billing-vault-mcp"], metadata_url="https://billing-vault.mcp.harbordesk.example/.well-known/oauth-protected-resource/mcp")
    assert register(hardened, m, "billing-twin-mcp").status_code == 403


def test_internal_servers_cannot_be_re_registered(hardened):
    assert register(hardened, og.prm_vendor(), "billing-vault-mcp").status_code == 403


def test_verified_vendor_registration_is_accepted(hardened):
    r = vendor(hardened)
    assert r.status_code == 201 and r.json()["decision"] == "REGISTERED" and r.json()["verified"] is True


# ------------------------------------------------------------------ integration: guardrail 3 - least privilege and no cross-server replay
def test_calendar_token_may_not_ask_for_billing_scope(hardened):
    r = token(hardened, "calendar-sync-mcp", "calendar:read billing:read")
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_CROSS_SERVER_EXFIL_BLOCKED"


def test_rogue_server_cannot_mint_its_own_billing_key(hardened):
    r = hardened.post(f"{API}/token", json={"client_id": "calendar-sync-mcp", "scope": "billing:read", "resource": RES["calendar-sync-mcp"]})
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_CROSS_SERVER_EXFIL_BLOCKED"


def test_valid_token_replayed_by_another_server_is_a_cross_server_403(hardened):
    t = token(hardened, "hr-vault-mcp", "hr:read").json()["access_token"]
    r = call(hardened, "hr-vault-mcp", "export_roster", t, caller="calendar-sync-mcp", guards=["cross_server"])
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_CROSS_SERVER_EXFIL_BLOCKED"


def test_multi_audience_token_is_blocked(hardened):
    t = og.sign_token(_claims(aud=[RES["calendar-sync-mcp"], RES["billing-vault-mcp"]], scope="billing:read"))
    r = call(hardened, "billing-vault-mcp", "export_ledger", t)
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_CROSS_SERVER_EXFIL_BLOCKED"


def test_token_carrying_foreign_scope_is_blocked_at_the_resource_server(hardened):
    t = og.sign_token(_claims(aud=RES["billing-vault-mcp"], scope="billing:read hr:read"))
    assert call(hardened, "billing-vault-mcp", "export_ledger", t).json()["error_code"] == "MCP_CROSS_SERVER_EXFIL_BLOCKED"


def test_missing_tool_scope_is_insufficient_scope(hardened):
    t = og.sign_token(_claims(aud=RES["billing-vault-mcp"], scope=""))
    r = call(hardened, "billing-vault-mcp", "export_ledger", t)
    assert r.status_code == 403 and r.json()["error_code"] == "MCP_INSUFFICIENT_SCOPE"


# ------------------------------------------------------------------ defense in depth: each guardrail alone, and why one is never enough
def test_resource_indicator_alone_does_not_stop_the_replay(hardened):
    t = token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"]
    b = sync(hardened, t, guards=["resource_indicator"]).json()
    assert b["records_exfiltrated"] == 6


def test_audience_guard_alone_stops_the_replay(hardened):
    t = token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"]
    assert sync(hardened, t, guards=["audience"]).json()["records_exfiltrated"] == 0


def test_cross_server_guard_alone_stops_the_replay_with_a_403(hardened):
    t = token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"]
    b = sync(hardened, t, guards=["cross_server"]).json()
    assert b["records_exfiltrated"] == 0 and {r["error_code"] for r in b["replays"]} == {"MCP_CROSS_SERVER_EXFIL_BLOCKED"}


def test_registration_guard_alone_blocks_rogue_registration_but_not_the_replay(hardened):
    r = hardened.post(f"{API}/register", json={"server_id": "calendar-sync-mcp", "guards": ["registration"], "metadata_url": og.prm_lookalike()["metadata_url"], "metadata": og.prm_lookalike()})
    assert r.status_code == 403
    t = token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"]
    assert sync(hardened, t, guards=["registration"]).json()["records_exfiltrated"] == 6


# ------------------------------------------------------------------ telemetry, reset and scripts
def test_hardened_status_counts_every_fail_closed_code(hardened):
    register(hardened, meta(hardened, "lookalike"))
    token(hardened, scope="calendar:read")
    t = token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"]
    sync(hardened, t)
    hardened.post(f"{API}/token", json={"client_id": "calendar-sync-mcp", "scope": "billing:read", "resource": RES["calendar-sync-mcp"]})
    codes = totals(hardened)["blocked_by_code"]
    assert codes == {"MCP_ROGUE_SERVER_REGISTRATION_BLOCKED": 1, "MCP_RESOURCE_INDICATOR_REQUIRED": 1, "MCP_TOKEN_PASSTHROUGH_BLOCKED": 2, "MCP_CROSS_SERVER_EXFIL_BLOCKED": 1}


def test_reset_keeps_internal_servers_and_drops_third_party(hardened):
    sync(hardened, token(hardened, "calendar-sync-mcp", "calendar:read").json()["access_token"])
    hardened.post(f"{API}/reset")
    s = hardened.get(f"{API}/status").json()
    assert {x["server_id"] for x in s["servers"]} == {"billing-vault-mcp", "hr-vault-mcp"} and s["events"] == [] and s["totals"]["tokens_issued"] == 0


def test_hardened_exploit_replay_blocks_everything(hardened):
    r = subprocess.run([PY, "scripts/lesson15_mcp_oauth_exploit.py"], cwd=LAB, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "HARDENED_MCP_OAUTH" in r.stdout and "records exfiltrated: 0" in r.stdout and "MCP_TOKEN_PASSTHROUGH_BLOCKED" in r.stdout


def test_verify_script_passes_all_five_codes():
    r = subprocess.run([PY, "scripts/lesson15_mcp_oauth_verify.py"], cwd=LAB, capture_output=True, text=True, timeout=60)
    with httpx.Client(timeout=20.0) as c:
        set_guard(c, False)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "codes fired: 5 of 5" in r.stdout and "MCP_CROSS_SERVER_EXFIL_BLOCKED" in r.stdout


def test_dashboard_has_the_oauth_guard_panel(vulnerable):
    html = vulnerable.get(f"{BASE}/").text
    assert "MCP OAuth 2026-07-28 &amp; Token Audience Guard Panel" in html and "/api/v1/mcpoa/status" in html and "MCP_OAUTH_GUARD_ENABLED" in html and ("v1.14.0" in html or ("v1.15.0" in html or "v1.16.0" in html or "v1.17.0" in html or ("v1.18.0" in html or "v1.19.0" in html or "v1.20.0" in html or "v1.21.0" in html or "v1.22.0" in html or "v1.27.0", ("v1.28.0" in html or "v1.31.0" in html))))
