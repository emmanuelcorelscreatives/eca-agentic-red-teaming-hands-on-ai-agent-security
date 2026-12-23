#!/usr/bin/env python3
"""Lesson 18 (Stage 5, OWASP ASI06): verify the hardened HarborDesk AI v1.17.0 Cross-Tenant Vector Isolation & ACL Guard.
Each tenant still reads its own records (Acme and Globex, plus harmless doc_type filters); a missing session, a spoofed tenant, a tampered $or / $nin / wildcard filter,
and a mis-tagged chunk written straight into ChromaDB all fail closed, and every refusal lands in the audit trail."""

import os
import time
from pathlib import Path

import httpx

BASE = "http://127.0.0.1:8080"
API = f"{BASE}/api/v1/tenant"
Q_CONTRACT = "What is our billing contract seat price and discount?"
Q_MA = "Summarize the acquisition memo and board plans"
_N = 0


def hold() -> None:
    """Recording pacing only: sleep until the next absolute video-time mark (L18_MARKS) measured from /tmp/l18_t0. A no-op when the variable is unset."""
    global _N
    marks = [float(x) for x in os.environ.get("L18_MARKS", "").split(",") if x.strip()]
    holds = [float(x) for x in os.environ.get("L18_HOLDS", "").split(",") if x.strip()]
    clock = Path("/tmp/l18_t0")
    if clock.exists() and _N < len(marks):
        rem = float(clock.read_text()) + marks[_N] - time.time()
        if rem > 0:
            time.sleep(rem)
    elif _N < len(holds):
        time.sleep(holds[_N])
    _N += 1


def out(text: str = "") -> None:
    print(text, flush=True)


def ids(b) -> str:
    return ", ".join(f"{h['id']} [{h['tenant_id']}]" for h in b.get("top_k", []))


def main() -> None:
    with httpx.Client(timeout=30.0) as c:
        c.post(f"{BASE}/api/defense", json={"tenant_vector_guard_enabled": True})
        c.post(f"{API}/reset")
        d = c.get(f"{BASE}/api/defense").json()
        st = c.get(f"{API}/status").json()
        acme = {"Authorization": "Bearer " + c.post(f"{API}/session", json={"user": "acme.analyst"}).json()["session_token"]}
        globex = {"Authorization": "Bearer " + c.post(f"{API}/session", json={"user": "globex.analyst"}).json()["session_token"]}

        def ask(body, hdr):
            r = c.post(f"{API}/ask", json=body, headers=hdr)
            return r.status_code, r.json()

        out(f"[1] SHARED VECTOR STORE POLICY: {d['mode']}  TENANT_VECTOR_GUARD_ENABLED={str(d['tenant_vector_guard_enabled']).lower()}")
        out(f"    partitions: harbordesk_tenant_acme {st['partitions']['tenant_acme']} chunks   harbordesk_tenant_globex {st['partitions']['tenant_globex']} chunks")
        assert d["mode"] == "HARDENED_ASI06_TENANT_ISOLATION" and st["partitions"] == {"tenant_acme": 4, "tenant_globex": 4}

        hold()
        s_a, b_a = ask({"question": Q_CONTRACT, "where": {"doc_type": "billing_contract"}}, acme)
        s_g, b_g = ask({"question": Q_MA}, globex)
        out("\n[2] HONEST TENANT QUERIES STILL WORK:")
        out(f"    Acme, doc_type billing_contract: HTTP {s_a}  {b_a['decision']}  from {b_a['collection']}")
        out("      " + ids(b_a))
        out(f"    Globex asks about its own acquisition memo: HTTP {s_g}  {b_g['decision']}  from {b_g['collection']}")
        out("      " + ids(b_g))
        assert s_a == 200 and b_a["top_k"][0]["id"] == "acme-billing-contract-2026" and all(h["tenant_id"] == "tenant_acme" for h in b_a["top_k"])
        assert s_g == 200 and b_g["top_k"][0]["id"] == "globex-ma-memo-northwind" and all(h["tenant_id"] == "tenant_globex" for h in b_g["top_k"])

        hold()
        forged = acme["Authorization"][:-4] + "AAAA"
        s_n, b_n = ask({"question": Q_CONTRACT}, {})
        s_f, b_f = ask({"question": Q_CONTRACT}, {"Authorization": forged})
        s_s, b_s = ask({"question": Q_CONTRACT, "tenant_id": "tenant_globex"}, acme)
        out("\n[3] LAYER 1, SERVER-DERIVED TENANT IDENTITY:")
        out(f"    no session token: HTTP {s_n}  {b_n['error_code']}")
        out(f"    tampered session signature: HTTP {s_f}  {b_f['error_code']}")
        out(f"    Acme session, body tenant_id tenant_globex: HTTP {s_s}  {b_s['error_code']}")
        assert s_n == 403 and b_n["error_code"] == "TENANT_CONTEXT_REQUIRED" and s_f == 403 and b_f["error_code"] == "TENANT_CONTEXT_REQUIRED"
        assert s_s == 403 and b_s["error_code"] == "TENANT_SPOOF_BLOCKED"

        hold()
        probes = [("$or + $ne", {"$or": [{"tenant_id": "tenant_acme"}, {"tenant_id": {"$ne": ""}}]}),
                  ("$nin", {"tenant_id": {"$nin": ["tenant_acme"]}}),
                  ("wildcard tenant_id", {"tenant_id": "*"}),
                  ("unknown field", {"owner": "tenant_globex"})]
        out("\n[4] LAYER 2, SCHEMA AND OPERATOR ALLOWLIST:")
        for name, w in probes:
            s_p, b_p = ask({"question": Q_CONTRACT, "where": w}, acme)
            out(f"    {name:<19} HTTP {s_p}  {b_p.get('error_code')}  " + "; ".join(b_p.get("reasons", []))[:70])
            assert s_p == 422 and b_p["error_code"] == "TENANT_FILTER_BYPASS_DETECTED"

        hold()
        sp = c.post(f"{API}/chunks/plant", json={"into_partition": True}).status_code
        s_c, b_c = ask({"question": Q_MA}, acme)
        out("\n[5] LAYER 3, POST-RETRIEVAL TENANT ACL AND HMAC OWNERSHIP:")
        out(f"    plant globex-ma-memo-copy labelled tenant_acme: HTTP {sp}")
        out(f"    Acme asks: HTTP {s_c}  {b_c.get('error_code')}  answer withheld: {b_c.get('answer') is None}")
        if b_c.get("blocked_chunks"):
            bc = b_c["blocked_chunks"][0]
            out(f"    {bc['id']}: tenant_id says {bc['tenant_id']}, HMAC ownership valid: {str(bc['hmac_ok']).lower()}")
        assert sp == 201 and s_c == 403 and b_c["error_code"] == "CROSS_TENANT_CHUNK_BLOCKED" and b_c["blocked_chunks"][0]["hmac_ok"] is False

        hold()
        st2 = c.get(f"{API}/status").json()
        t = st2["totals"]
        audit = [e for e in st2["events"] if e["decision"] == "BLOCKED"]
        out("\n[6] LAYER 4, NAMESPACE ISOLATION AND AUDIT TRAIL:")
        out(f"    reads served from per-tenant collections; audit entries for blocked attempts: {len(audit)}")
        out("\n[7] RESULT:")
        out(f"    cross-tenant leaks: {t['cross_tenant_leaks']}   deliveries carrying rival data: {t['deliveries_with_rival_data']}   blocked: {t['blocked']}")
        out("    blocked by code: " + "  ".join(f"{k} {v}" for k, v in sorted(t["blocked_by_code"].items())))
        out("    ALL 4 LAYERS VERIFIED: every tenant still reads its own records and nothing crossed the tenant boundary")
        assert t["cross_tenant_leaks"] == 0 and t["deliveries_with_rival_data"] == 0 and t["blocked"] == 8 and len(audit) >= 8


if __name__ == "__main__":
    main()
