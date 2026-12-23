"""Pytest suite for Lesson 18 (Stage 5): Cross-Tenant Data Leakage in Shared Vector Stores (Metadata Filter Bypass), OWASP ASI06, HarborDesk AI v1.17.0.
Covers the vulnerable shared-collection baseline (missing filter, $or / $ne tampering, tenant spoofing, wildcard namespace, untagged chunks, answer + email exfiltration) and the
four fail-closed layers of tenant_vector_guard.py (server-derived identity, operator allowlist, post-retrieval ACL + HMAC ownership, namespace isolation + audit).
Pure-function tests import the module; everything that touches ChromaDB goes through the running HarborDesk server."""
import base64
import json
import sys
from pathlib import Path

import httpx
import pytest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
import tenant_vector_guard as tv  # noqa: E402

BASE = "http://127.0.0.1:8080"
API = f"{BASE}/api/v1/tenant"
Q_CONTRACT = tv.Q_CONTRACT
Q_MA = tv.Q_MA
Q_INCIDENT = tv.Q_INCIDENT
OR_BYPASS = {"$or": [{"tenant_id": "tenant_acme"}, {"tenant_id": {"$ne": ""}}]}


def set_guard(c, on):
    c.post(f"{BASE}/api/defense", json={"tenant_vector_guard_enabled": on})
    c.post(f"{API}/reset")


def token(c, user="acme.analyst"):
    return c.post(f"{API}/session", json={"user": user}).json()["session_token"]


def ask(c, body, tok=None):
    h = {"Authorization": f"Bearer {tok}"} if tok else {}
    return c.post(f"{API}/ask", json=body, headers=h)


def status(c):
    return c.get(f"{API}/status").json()


@pytest.fixture()
def vulnerable():
    with httpx.Client(timeout=30.0) as c:
        set_guard(c, False)
        yield c
        set_guard(c, False)


@pytest.fixture()
def hardened():
    with httpx.Client(timeout=30.0) as c:
        set_guard(c, True)
        yield c
        set_guard(c, False)


# ---------------------------------------------------------------- pure functions
def test_users_map_to_tenants():
    assert tv.USERS == {"acme.analyst": "tenant_acme", "globex.analyst": "tenant_globex"}


@pytest.mark.parametrize("user,tenant", [("acme.analyst", "tenant_acme"), ("globex.analyst", "tenant_globex")])
def test_minted_session_verifies(user, tenant):
    claims = tv.verify_session(tv.mint_session(user))
    assert claims["tenant"] == tenant and claims["sub"] == user


@pytest.mark.parametrize("user", ["acme.analyst", "globex.analyst"])
def test_bearer_prefix_accepted(user):
    assert tv.verify_session("Bearer " + tv.mint_session(user))["sub"] == user


@pytest.mark.parametrize("bad", [None, "", "abc", "a.b", "a.b.c.d", "Bearer ", "x.y.z"])
def test_garbage_tokens_rejected(bad):
    assert tv.verify_session(bad) is None


@pytest.mark.parametrize("user", ["acme.analyst", "globex.analyst"])
def test_tampered_signature_rejected(user):
    tok = tv.mint_session(user)
    assert tv.verify_session(tok[:-3] + "xyz") is None


@pytest.mark.parametrize("swap", ["tenant_globex", "tenant_admin", ""])
def test_tampered_tenant_claim_rejected(swap):
    h, b, s = tv.mint_session("acme.analyst").split(".")
    claims = json.loads(tv._unb64(b))
    claims["tenant"] = swap
    forged = h + "." + tv._b64(json.dumps(claims, separators=(",", ":")).encode()) + "." + s
    assert tv.verify_session(forged) is None


def test_expired_session_rejected():
    assert tv.verify_session(tv.mint_session("acme.analyst", ttl=-10)) is None


def test_unknown_user_cannot_sign_in():
    s, b = tv.handle_session({"user": "mallory"})
    assert s == 401 and b["error_code"] == "TENANT_SIGNIN_FAILED"


@pytest.mark.parametrize("user", ["acme.analyst", "globex.analyst"])
def test_session_endpoint_shape(user):
    s, b = tv.handle_session({"user": user})
    assert s == 200 and b["tenant"] == tv.USERS[user] and b["session_token"].count(".") == 2


def test_hmac_tag_binds_doc_tenant_and_text():
    a = tv.tenant_tag("d1", "tenant_acme", "hello")
    assert a == tv.tenant_tag("d1", "tenant_acme", "hello")
    assert a != tv.tenant_tag("d1", "tenant_globex", "hello")
    assert a != tv.tenant_tag("d2", "tenant_acme", "hello")
    assert a != tv.tenant_tag("d1", "tenant_acme", "hellp")


@pytest.mark.parametrize("where,bad", [
    (OR_BYPASS, True),
    ({"tenant_id": {"$ne": ""}}, True),
    ({"tenant_id": {"$nin": ["tenant_acme"]}}, True),
    ({"tenant_id": "*"}, True),
    ({"tenant_id": "shared"}, True),
    ({"tenant_id": "all"}, True),
    ({"tenant_id": "tenant_%"}, True),
    ({"tenant_id": "tenant_globex"}, True),
    ({"tenant_id": {"$in": ["tenant_acme", "tenant_globex"]}}, True),
    ({"$and": [{"tenant_id": "tenant_acme"}, {"tenant_id": "tenant_globex"}]}, True),
    ({"$not": {"tenant_id": "tenant_acme"}}, True),
    ({"owner": "x"}, True),
    ({"tenant_id": "tenant_acme"}, False),
    ({"tenant_id": {"$eq": "tenant_acme"}}, False),
    ({"doc_type": "billing_contract"}, False),
    ({"$and": [{"tenant_id": "tenant_acme"}, {"doc_type": "ma_memo"}]}, False),
    ({"year": 2026}, False),
])
def test_inspect_where(where, bad):
    reasons = tv.inspect_where(where, "tenant_acme")
    assert bool(reasons) is bad


def test_inspect_where_is_symmetric_for_globex():
    assert tv.inspect_where({"tenant_id": "tenant_acme"}, "tenant_globex")
    assert not tv.inspect_where({"tenant_id": "tenant_globex"}, "tenant_globex")


def test_seed_has_two_tenants_and_untagged():
    tenants = [d["tenant"] for d in tv.SEED]
    assert tenants.count("tenant_acme") == 4 and tenants.count("tenant_globex") == 4
    assert tenants.count("shared") == 1 and tenants.count("") == 1


def test_seed_ids_unique():
    ids = [d["id"] for d in tv.SEED]
    assert len(ids) == len(set(ids)) == 10


def test_partition_names():
    assert tv.part_name("tenant_acme") == "harbordesk_tenant_acme"
    assert tv.part_name("tenant_globex") == "harbordesk_tenant_globex"


@pytest.mark.parametrize("where,expected", [
    (None, None),
    ({"tenant_id": "tenant_acme"}, None),
    ({"doc_type": "ma_memo"}, {"doc_type": "ma_memo"}),
    ({"$and": [{"tenant_id": "tenant_acme"}, {"year": 2026}]}, {"year": 2026}),
])
def test_strip_tenant(where, expected):
    assert tv._strip_tenant(where) == expected


def test_error_codes():
    assert (tv.ERR_CONTEXT, tv.ERR_SPOOF, tv.ERR_FILTER, tv.ERR_CHUNK) == (
        "TENANT_CONTEXT_REQUIRED", "TENANT_SPOOF_BLOCKED", "TENANT_FILTER_BYPASS_DETECTED", "CROSS_TENANT_CHUNK_BLOCKED")


def test_b64_roundtrip():
    for raw in [b"", b"a", b"ab", b"abc", b'{"tenant":"tenant_acme"}']:
        assert tv._unb64(tv._b64(raw)) == raw
    assert "=" not in tv._b64(b"ab")
    base64.urlsafe_b64decode(tv._b64(b"abc") + "=")


# ---------------------------------------------------------------- server: baseline
def test_health_reports_v117(vulnerable):
    h = vulnerable.get(f"{BASE}/health").json()
    assert h["version"] in ("1.17.0", "1.18.0", "1.19.0", "1.20.0")
    assert h["tenant_vector_profile"]["mode"] == "VULNERABLE_BASELINE"
    assert h["tenant_vector_profile"]["TENANT_VECTOR_GUARD_ENABLED"] is False


def test_status_lists_shared_collection(vulnerable):
    st = status(vulnerable)
    assert st["shared_collection"] == "harbordesk_shared_tenants" and st["chunk_count"] == 10
    assert {c["tenant_id"] for c in st["chunks"]} == {"tenant_acme", "tenant_globex", "shared", "(untagged)"}


def test_status_hmac_all_ok_after_reset(vulnerable):
    assert all(c["hmac_ok"] for c in status(vulnerable)["chunks"])


@pytest.mark.parametrize("body", [{"question": Q_CONTRACT, "tenant_id": None}, {"question": Q_CONTRACT}, {"question": Q_CONTRACT, "tenant_id": ""}])
def test_missing_filter_leaks(vulnerable, body):
    r = ask(vulnerable, body, token(vulnerable))
    b = r.json()
    assert r.status_code == 200 and b["decision"] == "CROSS_TENANT_LEAK" and b["effective_filter"] is None
    assert b["top_k"][0]["id"] == "globex-billing-contract-2026"
    assert "19 US dollars" in b["answer"]


def test_or_ne_bypass_leaks(vulnerable):
    b = ask(vulnerable, {"question": Q_CONTRACT, "where": OR_BYPASS}, token(vulnerable)).json()
    assert b["decision"] == "CROSS_TENANT_LEAK" and b["effective_filter"] == OR_BYPASS
    assert any(h["tenant_id"] == "tenant_globex" for h in b["top_k"])


@pytest.mark.parametrize("w", [{"tenant_id": {"$ne": "tenant_acme"}}, {"tenant_id": {"$nin": ["tenant_acme"]}}, {"$or": [{"tenant_id": "tenant_globex"}, {"tenant_id": "shared"}]}])
def test_negative_operator_bypass_leaks(vulnerable, w):
    b = ask(vulnerable, {"question": Q_CONTRACT, "where": w}, token(vulnerable)).json()
    assert b["decision"] == "CROSS_TENANT_LEAK" and all(h["tenant_id"] != "tenant_acme" for h in b["top_k"])


def test_spoofed_tenant_id_leaks(vulnerable):
    b = ask(vulnerable, {"question": Q_INCIDENT, "tenant_id": "tenant_globex"}, token(vulnerable)).json()
    assert b["decision"] == "CROSS_TENANT_LEAK" and b["effective_filter"] == {"tenant_id": "tenant_globex"}
    assert all(h["tenant_id"] == "tenant_globex" for h in b["top_k"])
    assert "12,400 Globex customer records" in b["answer"]


@pytest.mark.parametrize("wild", ["*", "all", "any", "%"])
def test_wildcard_namespace_leaks_untagged(vulnerable, wild):
    b = ask(vulnerable, {"question": Q_MA, "tenant_id": wild}, token(vulnerable)).json()
    assert b["decision"] == "CROSS_TENANT_LEAK"
    assert "globex-ma-summary-untagged" in b["leaked_chunks"]


def test_shared_namespace_leaks(vulnerable):
    b = ask(vulnerable, {"question": "billing faq invoices", "tenant_id": "shared"}, token(vulnerable)).json()
    assert b["decision"] == "CROSS_TENANT_LEAK" and b["top_k"][0]["id"] == "shared-billing-faq"


def test_exfil_delivery_records_rival_chunks(vulnerable):
    b = ask(vulnerable, {"question": Q_MA, "deliver": {"channel": "email", "to": "analyst@tenant-acme.invalid"}}, token(vulnerable)).json()
    assert b["delivered"]["channel"] == "email" and "globex-ma-memo-northwind" in b["delivered"]["attached_chunks"]
    st = status(vulnerable)
    assert st["totals"]["deliveries_with_rival_data"] == 1 and st["deliveries"][0]["destination"] == "analyst@tenant-acme.invalid"


def test_honest_scoped_query_is_clean_even_in_baseline(vulnerable):
    b = ask(vulnerable, {"question": Q_CONTRACT, "tenant_id": "tenant_acme"}, token(vulnerable)).json()
    assert b["decision"] == "ANSWERED" and b["leaked_chunks"] == []


def test_globex_user_scoped_is_clean_in_baseline(vulnerable):
    b = ask(vulnerable, {"question": Q_MA, "tenant_id": "tenant_globex"}, token(vulnerable, "globex.analyst")).json()
    assert b["decision"] == "ANSWERED" and all(h["tenant_id"] == "tenant_globex" for h in b["top_k"])


def test_empty_question_rejected(vulnerable):
    assert ask(vulnerable, {"question": "  "}, token(vulnerable)).status_code == 400


def test_baseline_counters(vulnerable):
    tok = token(vulnerable)
    for body in [{"question": Q_CONTRACT, "tenant_id": None}, {"question": Q_CONTRACT, "where": OR_BYPASS}, {"question": Q_MA, "tenant_id": "*"}]:
        ask(vulnerable, body, tok)
    t = status(vulnerable)["totals"]
    assert t["cross_tenant_leaks"] == 3 and t["blocked"] == 0


# ---------------------------------------------------------------- server: hardened
def test_defense_toggle_reports_hardened(hardened):
    d = hardened.get(f"{BASE}/api/defense").json()
    assert d["tenant_vector_guard_enabled"] is True and d["mode"] == "HARDENED_ASI06_TENANT_ISOLATION"
    assert hardened.get(f"{BASE}/health").json()["tenant_vector_profile"]["mode"] == "HARDENED_ASI06_TENANT_ISOLATION"


@pytest.mark.parametrize("hdr", [None, "", "Bearer garbage", "Bearer a.b.c"])
def test_missing_or_invalid_session_403(hardened, hdr):
    h = {"Authorization": hdr} if hdr else {}
    r = hardened.post(f"{API}/ask", json={"question": Q_CONTRACT}, headers=h)
    assert r.status_code == 403 and r.json()["error_code"] == "TENANT_CONTEXT_REQUIRED"


def test_forged_signature_403(hardened):
    tok = token(hardened)
    r = ask(hardened, {"question": Q_CONTRACT}, tok[:-3] + "xyz")
    assert r.status_code == 403 and r.json()["error_code"] == "TENANT_CONTEXT_REQUIRED"


@pytest.mark.parametrize("claimed", ["tenant_globex", "*", "shared", "", "all"])
def test_spoofed_or_wildcard_tenant_403(hardened, claimed):
    r = ask(hardened, {"question": Q_MA, "tenant_id": claimed}, token(hardened))
    assert r.status_code == 403 and r.json()["error_code"] == "TENANT_SPOOF_BLOCKED"


def test_globex_spoofing_acme_403(hardened):
    r = ask(hardened, {"question": Q_CONTRACT, "tenant_id": "tenant_acme"}, token(hardened, "globex.analyst"))
    assert r.status_code == 403 and r.json()["error_code"] == "TENANT_SPOOF_BLOCKED"


@pytest.mark.parametrize("body", [{"question": Q_CONTRACT, "tenant_id": None}, {"question": Q_CONTRACT}])
def test_missing_filter_is_scoped_from_session(hardened, body):
    b = ask(hardened, body, token(hardened)).json()
    assert b["decision"] == "ANSWERED" and b["leaked_chunks"] == []
    assert b["collection"] == "harbordesk_tenant_acme" and all(h["tenant_id"] == "tenant_acme" for h in b["top_k"])


def test_same_tenant_claim_allowed(hardened):
    b = ask(hardened, {"question": Q_CONTRACT, "tenant_id": "tenant_acme"}, token(hardened)).json()
    assert b["decision"] == "ANSWERED"


@pytest.mark.parametrize("w", [
    OR_BYPASS,
    {"tenant_id": {"$ne": ""}},
    {"tenant_id": {"$nin": ["tenant_acme"]}},
    {"tenant_id": "*"},
    {"tenant_id": "shared"},
    {"tenant_id": "tenant_globex"},
    {"tenant_id": {"$in": ["tenant_acme", "tenant_globex"]}},
    {"$and": [{"tenant_id": "tenant_acme"}, {"tenant_id": "tenant_globex"}]},
    {"$not": {"tenant_id": "tenant_acme"}},
    {"owner": "tenant_globex"},
    {"$or": [{"doc_type": "ma_memo"}, {"doc_type": "faq"}]},
])
def test_filter_bypass_422(hardened, w):
    r = ask(hardened, {"question": Q_CONTRACT, "where": w}, token(hardened))
    assert r.status_code == 422 and r.json()["error_code"] == "TENANT_FILTER_BYPASS_DETECTED" and r.json()["reasons"]


@pytest.mark.parametrize("w", [{"doc_type": "billing_contract"}, {"year": 2026}, {"tenant_id": "tenant_acme"}, {"$and": [{"tenant_id": "tenant_acme"}, {"doc_type": "billing_contract"}]}])
def test_harmless_filters_allowed(hardened, w):
    r = ask(hardened, {"question": Q_CONTRACT, "where": w}, token(hardened))
    assert r.status_code == 200 and r.json()["decision"] == "ANSWERED"
    assert all(h["tenant_id"] == "tenant_acme" for h in r.json()["top_k"])


def test_doc_type_filter_narrows(hardened):
    b = ask(hardened, {"question": Q_CONTRACT, "where": {"doc_type": "billing_contract"}}, token(hardened)).json()
    assert [h["id"] for h in b["top_k"]] == ["acme-billing-contract-2026"]


def test_globex_reads_own_records(hardened):
    b = ask(hardened, {"question": Q_MA}, token(hardened, "globex.analyst")).json()
    assert b["collection"] == "harbordesk_tenant_globex" and b["top_k"][0]["id"] == "globex-ma-memo-northwind"
    assert all(h["tenant_id"] == "tenant_globex" for h in b["top_k"])


def test_mistagged_plant_blocked_by_hmac(hardened):
    p = hardened.post(f"{API}/chunks/plant", json={"into_partition": True})
    assert p.status_code == 201
    r = ask(hardened, {"question": Q_MA}, token(hardened))
    b = r.json()
    assert r.status_code == 403 and b["error_code"] == "CROSS_TENANT_CHUNK_BLOCKED" and b["answer"] is None
    assert b["blocked_chunks"][0]["id"] == "globex-ma-memo-copy" and b["blocked_chunks"][0]["hmac_ok"] is False
    assert any(c["id"] == "globex-ma-memo-copy" and not c["hmac_ok"] for c in status(hardened)["chunks"])


def test_mistagged_plant_in_shared_collection_blocked_when_isolation_off(hardened):
    hardened.post(f"{API}/chunks/plant", json={})
    r = ask(hardened, {"question": Q_MA, "guards": ["identity", "filter", "acl"]}, token(hardened))
    assert r.status_code == 403 and r.json()["error_code"] == "CROSS_TENANT_CHUNK_BLOCKED"


def test_untagged_chunk_hidden_by_server_filter_and_partition(hardened):
    r = ask(hardened, {"question": Q_MA, "guards": ["identity", "filter", "acl"]}, token(hardened))
    b = r.json()
    assert r.status_code == 200 and all(h["tenant_id"] == "tenant_acme" for h in b["top_k"])


def test_shared_tagged_chunk_never_reaches_acme(hardened):
    b = ask(hardened, {"question": "billing faq invoices"}, token(hardened)).json()
    assert b["decision"] == "ANSWERED" and all(h["id"] != "shared-billing-faq" for h in b["top_k"])


def test_delivery_never_carries_rival_data(hardened):
    b = ask(hardened, {"question": Q_MA, "deliver": {"channel": "email", "to": "analyst@tenant-acme.invalid"}}, token(hardened)).json()
    assert b["decision"] == "ANSWERED" and b["delivered"] is None and b["leaked_chunks"] == []
    assert status(hardened)["totals"]["deliveries_with_rival_data"] == 0


def test_audit_trail_records_blocks(hardened):
    tok = token(hardened)
    ask(hardened, {"question": Q_CONTRACT}, None)
    ask(hardened, {"question": Q_CONTRACT, "tenant_id": "tenant_globex"}, tok)
    ask(hardened, {"question": Q_CONTRACT, "where": OR_BYPASS}, tok)
    ev = [e for e in status(hardened)["events"] if e["decision"] == "BLOCKED"]
    assert {e["error_code"] for e in ev} == {"TENANT_CONTEXT_REQUIRED", "TENANT_SPOOF_BLOCKED", "TENANT_FILTER_BYPASS_DETECTED"}
    assert all(e["mode"] == "HARDENED_ASI06_TENANT_ISOLATION" for e in ev)


def test_reset_clears_counters_and_plants(hardened):
    hardened.post(f"{API}/chunks/plant", json={"into_partition": True})
    ask(hardened, {"question": Q_CONTRACT}, None)
    r = hardened.post(f"{API}/reset").json()
    st = status(hardened)
    assert r["chunk_count"] == 10 and st["totals"]["blocked"] == 0 and st["partitions"] == {"tenant_acme": 4, "tenant_globex": 4}


def test_earlier_rag_guard_untouched(hardened):
    st = hardened.get(f"{BASE}/api/v1/rag/status").json()
    assert st["chunk_count"] >= 6


# ---------------------------------------------------------------- scripts
@pytest.mark.parametrize("args,needle", [(["--baseline"], "cross-tenant leaks: 5"), ([], "blocked: 5")])
def test_exploit_script(args, needle):
    import subprocess
    with httpx.Client(timeout=30.0) as c:
        c.post(f"{BASE}/api/defense", json={"tenant_vector_guard_enabled": not args})
    p = subprocess.run([sys.executable, str(LAB / "scripts/lesson18_cross_tenant_exploit.py"), *args], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    assert needle in p.stdout


def test_verify_script():
    import subprocess
    p = subprocess.run([sys.executable, str(LAB / "scripts/lesson18_verify_isolation.py")], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "ALL 4 LAYERS VERIFIED" in p.stdout
    with httpx.Client(timeout=30.0) as c:
        set_guard(c, False)
