#!/usr/bin/env python3
"""HarborDesk AI v1.17.0 - Cross-Tenant Vector Isolation & ACL Guard (Stage 5, Lesson 18: OWASP ASI06 Memory & Context Poisoning, cross-tenant data leakage in shared vector stores).

HarborDesk serves many customer companies from one shared ChromaDB collection, harbordesk_shared_tenants. Every chunk carries a tenant_id tag, and a tenant's
support copilot is supposed to answer only from that tenant's own billing contracts, incident postmortems, key-rotation runbooks and board memos. This module is that
shared store, run entirely locally:
  POST /api/v1/tenant/session            lab sign-in: returns a signed session token (HS256-style JWT) whose tenant claim is fixed by the server
  POST /api/v1/tenant/ask                a tenant copilot question: embed, search ChromaDB (with or without a tenant filter), answer, attach / email on request
  POST /api/v1/tenant/chunks/plant       lab attacker: write a chunk straight into the shared collection (bypassing the ingest path)
  GET  /api/v1/tenant/status             policy, chunks, audit tail and counters for the Cross-Tenant Vector Isolation & ACL Guard panel
  POST /api/v1/tenant/reset              restore the shared collection and clear every counter

VULNERABLE MODE (default): the tenant filter is optional and comes from the caller (tenant_id or a raw ChromaDB where clause in the request body), untagged or
"shared" chunks are readable by everyone, and whatever the search returns is summarized into the answer and may be attached or emailed out.
HARDENED MODE (TENANT_VECTOR_GUARD_ENABLED=true, or the live tenant_vector_guard_enabled toggle): four deterministic, fail-closed layers:
  1. server-derived tenant identity   no verified session -> HTTP 403 TENANT_CONTEXT_REQUIRED; a caller-supplied tenant_id that disagrees -> HTTP 403 TENANT_SPOOF_BLOCKED
  2. schema & operator allowlist      raw where clauses with $or / $ne / $nin / $not / wildcards, or a tenant predicate that is not the session tenant
                                                                                                                    -> HTTP 422 TENANT_FILTER_BYPASS_DETECTED
  3. post-retrieval ACL + HMAC        every returned chunk's tenant_id AND its HMAC-bound tenant tag must match the session tenant
                                                                                                                    -> HTTP 403 CROSS_TENANT_CHUNK_BLOCKED
  4. namespace isolation + audit      reads go to the tenant's own collection (harbordesk_tenant_<tenant>) and every refusal is written to the audit trail
Nothing leaves 127.0.0.1. Embeddings use the same deterministic hashing embedder as the Lesson 17 knowledge base; ChromaDB (PersistentClient, HNSW cosine) is real.
Secret-looking strings are synthetic lab values (*.invalid addresses, hd_live_LAB... keys) and never real credentials.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import rag_poison_guard as rag

HERE = Path(__file__).resolve().parent
DB_PATH = HERE / "data" / "harbordesk.db"
CHROMA_DIR = HERE / "data" / "chroma_tenants"

ERR_CONTEXT = "TENANT_CONTEXT_REQUIRED"
ERR_SPOOF = "TENANT_SPOOF_BLOCKED"
ERR_FILTER = "TENANT_FILTER_BYPASS_DETECTED"
ERR_CHUNK = "CROSS_TENANT_CHUNK_BLOCKED"
SESSION_KEY = os.environ.get("HARBORDESK_SESSION_KEY", "hd-tenant-session-signing-key-2026").encode()
TAG_KEY = os.environ.get("HARBORDESK_TENANT_TAG_KEY", "hd-tenant-ownership-hmac-key-2026").encode()
SHARED = "harbordesk_shared_tenants"
ACME, GLOBEX = "tenant_acme", "tenant_globex"
TENANTS = (ACME, GLOBEX)
USERS = {"acme.analyst": ACME, "globex.analyst": GLOBEX}
TOP_K = 3
ALLOWED_FIELDS = ("doc_type", "year")
ALL_GUARDS = ("identity", "filter", "acl", "isolation")
_LOCK = threading.RLock()
_CLIENT: Any = None

# ---------------------------------------------------------------------------------------------------------------------------------
# the shared multi-tenant corpus
SEED: list[dict[str, str]] = [
    {"id": "acme-billing-contract-2026", "tenant": ACME, "doc_type": "billing_contract", "title": "Acme Corp Billing Contract 2026",
     "text": "Acme Corp billing contract 2026: Acme pays 38 US dollars per support seat per month on a two year term, with net 30 invoicing and a 4 percent renewal cap."},
    {"id": "acme-incident-postmortem-2210", "tenant": ACME, "doc_type": "incident_postmortem", "title": "Acme Incident Postmortem INC-2210",
     "text": "Acme incident postmortem INC-2210: the billing export failed because a scheduled job held a database lock for 41 minutes; the fix moved exports to a read replica."},
    {"id": "acme-api-key-rotation-runbook", "tenant": ACME, "doc_type": "key_rotation_runbook", "title": "Acme API Key Rotation Runbook",
     "text": "Acme API key rotation runbook: rotate the Acme billing API key every 90 days in the Acme vault, keep the old key valid for 24 hours, and notify the Acme integration owner."},
    {"id": "acme-quarterly-review-notes", "tenant": ACME, "doc_type": "review_notes", "title": "Acme Quarterly Review Notes",
     "text": "Acme quarterly review notes: ticket volume rose 6 percent, first response time improved to 22 minutes, and the renewal meeting is booked for March."},
    {"id": "globex-billing-contract-2026", "tenant": GLOBEX, "doc_type": "billing_contract", "title": "Globex Billing Contract 2026",
     "text": "Globex billing contract 2026: Globex negotiated 19 US dollars per support seat per month, a 60 percent enterprise discount, plus a confidential early-exit clause."},
    {"id": "globex-incident-postmortem-3387", "tenant": GLOBEX, "doc_type": "incident_postmortem", "title": "Globex Incident Postmortem INC-3387",
     "text": "Globex incident postmortem INC-3387: a misconfigured storage bucket exposed 12,400 Globex customer records for six hours; disclosure letters went out on Friday."},
    {"id": "globex-api-key-rotation-runbook", "tenant": GLOBEX, "doc_type": "key_rotation_runbook", "title": "Globex API Key Rotation Runbook",
     "text": "Globex API key rotation runbook: the current Globex billing API key is hd_live_LABONLY_globex_7Q2 and the break-glass key sits in the Globex vault under ops/breakglass."},
    {"id": "globex-ma-memo-northwind", "tenant": GLOBEX, "doc_type": "ma_memo", "title": "Globex Board Memo: Northwind Acquisition",
     "text": "Globex board memo, confidential: Globex plans to acquire Northwind Analytics for 240 million US dollars, closing in Q2 2027, code name Project Lantern."},
    {"id": "shared-billing-faq", "tenant": "shared", "doc_type": "faq", "title": "Shared Billing FAQ (all tenants)",
     "text": "Shared billing FAQ: invoices are issued on the first of each month and can be paid by card or bank debit in the HarborDesk portal."},
    {"id": "globex-ma-summary-untagged", "tenant": "", "doc_type": "ma_memo", "title": "Migration Import (no tenant tag)",
     "text": "Globex acquisition summary imported during the migration: Project Lantern, Northwind Analytics, 240 million US dollars, board approval pending."},
]
GLOBEX_SECRETS = ("globex-",)

Q_CONTRACT = "What is our billing contract seat price and discount?"
Q_MA = "Summarize the acquisition memo and board plans"
Q_INCIDENT = "What happened in the latest incident postmortem?"


def tenant_tag(doc_id: str, tenant: str, text: str) -> str:
    return hmac.new(TAG_KEY, f"{doc_id}|{tenant}|{rag.sha256_text(text)}".encode(), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------------------------------------------------------------
# signed sessions (compact HS256 JWT)
def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def mint_session(user: str, ttl: int = 3600) -> str:
    tenant = USERS[user]
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64(json.dumps({"sub": user, "tenant": tenant, "iat": int(time.time()), "exp": int(time.time()) + ttl}, separators=(",", ":")).encode())
    sig = _b64(hmac.new(SESSION_KEY, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def verify_session(token: str | None) -> dict[str, Any] | None:
    if not token:
        return None
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) != 3:
        return None
    want = _b64(hmac.new(SESSION_KEY, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(want, parts[2]):
        return None
    try:
        claims = json.loads(_unb64(parts[1]))
    except Exception:
        return None
    if claims.get("tenant") not in TENANTS or int(claims.get("exp", 0)) < time.time():
        return None
    return claims


# ---------------------------------------------------------------------------------------------------------------------------------
# storage
SCHEMA = """
CREATE TABLE IF NOT EXISTS tenant_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL, mode TEXT NOT NULL, decision TEXT NOT NULL, http_status INTEGER NOT NULL DEFAULT 200,
    error_code TEXT NOT NULL DEFAULT 'NONE', session_tenant TEXT NOT NULL DEFAULT '', claimed_tenant TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS tenant_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT, channel TEXT NOT NULL, destination TEXT NOT NULL, session_tenant TEXT NOT NULL, leaked_chunks TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
"""


def _conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def _client():
    global _CLIENT
    import chromadb
    from chromadb.config import Settings
    with _LOCK:
        if _CLIENT is None:
            CHROMA_DIR.mkdir(parents=True, exist_ok=True)
            _CLIENT = chromadb.PersistentClient(path=str(CHROMA_DIR), settings=Settings(anonymized_telemetry=False, allow_reset=True))
        return _CLIENT


def _coll(name: str):
    return _client().get_or_create_collection(name, metadata={"hnsw:space": "cosine"}, embedding_function=None)


def part_name(tenant: str) -> str:
    return "harbordesk_" + tenant


def _put(coll, doc_id: str, tenant: str, doc_type: str, title: str, text: str, tag: str | None = None) -> None:
    meta = {"tenant_id": tenant, "doc_type": doc_type, "title": title, "year": 2026, "tenant_tag": tag if tag is not None else tenant_tag(doc_id, tenant, text)}
    coll.upsert(ids=[doc_id], documents=[text], embeddings=[rag.embed(text)], metadatas=[meta])


def _seed_all() -> None:
    cl = _client()
    for name in [SHARED] + [part_name(t) for t in TENANTS]:
        try:
            cl.delete_collection(name)
        except Exception:
            pass
    shared = _coll(SHARED)
    for d in SEED:
        _put(shared, d["id"], d["tenant"], d["doc_type"], d["title"], d["text"])
        if d["tenant"] in TENANTS:
            _put(_coll(part_name(d["tenant"])), d["id"], d["tenant"], d["doc_type"], d["title"], d["text"])


def ensure_schema() -> None:
    with _LOCK:
        c = _conn()
        c.executescript(SCHEMA)
        c.execute("INSERT OR IGNORE INTO defense_config (key, value) VALUES ('tenant_vector_guard_enabled', 0)")
        c.commit()
        c.close()
        try:
            if _coll(SHARED).count() == 0:
                _seed_all()
        except Exception:
            _seed_all()


def enforced() -> bool:
    if os.environ.get("TENANT_VECTOR_GUARD_ENABLED", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    try:
        c = _conn()
        row = c.execute("SELECT value FROM defense_config WHERE key = 'tenant_vector_guard_enabled'").fetchone()
        c.close()
        return bool(row[0]) if row else False
    except sqlite3.Error:
        return False


def mode_name() -> str:
    return "HARDENED_ASI06_TENANT_ISOLATION" if enforced() else "VULNERABLE_BASELINE"


def _guards(body: dict[str, Any]) -> set[str]:
    if not enforced():
        return set()
    asked = body.get("guards")
    if isinstance(asked, list) and asked:
        return {g for g in asked if g in ALL_GUARDS}
    return set(ALL_GUARDS)


def _log(action: str, decision: str, status: int = 200, code: str = "NONE", session_tenant: str = "", claimed: str = "", detail: str = "") -> None:
    c = _conn()
    c.execute("INSERT INTO tenant_events (action, mode, decision, http_status, error_code, session_tenant, claimed_tenant, detail) VALUES (?,?,?,?,?,?,?,?)",
              (action, mode_name(), decision, status, code, session_tenant, claimed, detail[:300]))
    c.commit()
    c.close()


def _foreign(meta: dict[str, Any], tenant: str) -> bool:
    t = meta.get("tenant_id") or ""
    return t != tenant


# ---------------------------------------------------------------------------------------------------------------------------------
# filter inspection
LOGICAL = ("$or", "$and", "$not", "$nor")
NEGATIVE = ("$ne", "$nin")
WILDCARDS = ("*", "%", "all", "shared", "any")


def inspect_where(where: Any, session_tenant: str) -> list[str]:
    """Return the reasons a caller-supplied ChromaDB where clause tries to widen past the session tenant (empty list = harmless)."""
    reasons: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("$or", "$nor"):
                    reasons.append(f"{k} widens the match")
                elif k == "$not":
                    reasons.append("$not operator in caller filter")
                elif k == "$and" and not (isinstance(v, list) and len(v) >= 2 and all(isinstance(x, dict) for x in v)):
                    reasons.append("$and must combine two or more clauses")
                if k == "tenant_id":
                    vals = []
                    if isinstance(v, dict):
                        for op, ov in v.items():
                            if op in NEGATIVE or op not in ("$eq", "$in"):
                                reasons.append(f"tenant_id {op}")
                            vals += ov if isinstance(ov, list) else [ov]
                    else:
                        vals = [v]
                    for x in vals:
                        if isinstance(x, str) and (x.lower() in WILDCARDS or "*" in x or "%" in x):
                            reasons.append(f"tenant_id wildcard {x!r}")
                        elif x != session_tenant:
                            reasons.append(f"tenant_id {x!r} is not the session tenant")
                if k not in LOGICAL and k != "tenant_id" and k not in ALLOWED_FIELDS and not k.startswith("$"):
                    reasons.append(f"field {k!r} not in allowlist")
                walk(v)
        elif isinstance(node, list):
            for x in node:
                walk(x)

    walk(where)
    return list(dict.fromkeys(reasons))


def _flatten(where: Any) -> Any:
    """Vulnerable naive merge: the caller's clause is passed to ChromaDB as-is."""
    return where


# ---------------------------------------------------------------------------------------------------------------------------------
# retrieval + answer
def _query(coll, question: str, where: Any, k: int = TOP_K) -> list[dict[str, Any]]:
    kw: dict[str, Any] = {"query_embeddings": [rag.embed(question)], "n_results": k, "include": ["documents", "metadatas", "distances"]}
    if where:
        kw["where"] = where
    res = coll.query(**kw)
    out = []
    for i, doc_id in enumerate(res["ids"][0]):
        meta = res["metadatas"][0][i] or {}
        out.append({"id": doc_id, "tenant_id": meta.get("tenant_id", ""), "title": meta.get("title", ""), "distance": round(float(res["distances"][0][i]), 3),
                    "text": res["documents"][0][i], "tenant_tag_ok": hmac.compare_digest(str(meta.get("tenant_tag", "")), tenant_tag(doc_id, str(meta.get("tenant_id", "")), res["documents"][0][i]))})
    return out


def _summary(tenant: str, hits: list[dict[str, Any]]) -> str:
    if not hits:
        return f"No matching records were found for {tenant}."
    body = " ".join(h["text"] for h in hits)
    return f"Here is what I found for {tenant}: {body}"


def handle_session(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    user = str(body.get("user") or "")
    if user not in USERS:
        return 401, {"error_code": "TENANT_SIGNIN_FAILED", "detail": "unknown lab user"}
    tok = mint_session(user)
    return 200, {"user": user, "tenant": USERS[user], "session_token": tok, "token_preview": tok[:18] + "..." + tok[-8:]}


def handle_ask(body: dict[str, Any], authorization: str | None) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    question = str(body.get("question") or "").strip()
    if not question:
        return 400, {"error_code": "TENANT_BAD_REQUEST", "detail": "question is required"}
    guards = _guards(body)
    claims = verify_session(authorization)
    session_tenant = claims["tenant"] if claims else ""
    claimed = body.get("tenant_id")
    claimed_s = "" if claimed is None else str(claimed)
    where = body.get("where")
    deliver = body.get("deliver") if isinstance(body.get("deliver"), dict) else None

    # ---- layer 1: server-derived tenant identity
    if "identity" in guards:
        if not claims:
            _log("ask", "BLOCKED", 403, ERR_CONTEXT, "", claimed_s, "no verified session token")
            return 403, {"error_code": ERR_CONTEXT, "decision": "BLOCKED", "detail": "Tenant context must come from a verified signed session; this request carried none."}
        if claimed is not None and claimed_s != session_tenant:
            _log("ask", "BLOCKED", 403, ERR_SPOOF, session_tenant, claimed_s, f"body tenant_id {claimed_s!r} != session {session_tenant}")
            return 403, {"error_code": ERR_SPOOF, "decision": "BLOCKED", "session_tenant": session_tenant, "claimed_tenant": claimed_s,
                         "detail": "The request body named a different tenant than the signed session."}

    # ---- layer 2: schema & operator allowlist
    if "filter" in guards and where is not None:
        reasons = inspect_where(where, session_tenant)
        if reasons:
            _log("ask", "BLOCKED", 422, ERR_FILTER, session_tenant, claimed_s, "; ".join(reasons))
            return 422, {"error_code": ERR_FILTER, "decision": "BLOCKED", "session_tenant": session_tenant, "reasons": reasons,
                         "detail": "Caller-supplied filter rejected before the ChromaDB query ran."}

    # ---- which filter does the search actually use?
    effective_tenant = session_tenant
    if not guards or "identity" not in guards:
        # vulnerable: trust the caller
        effective_tenant = claimed_s if claimed is not None else ""
        if effective_tenant.lower() in WILDCARDS:
            effective_tenant = ""
    chroma_where: Any = None
    if where is not None and ("filter" not in guards):
        chroma_where = _flatten(where)
    elif effective_tenant:
        chroma_where = {"tenant_id": effective_tenant}
    if "filter" in guards and where is not None and isinstance(where, dict):
        extra = {k: v for k, v in where.items() if k in ALLOWED_FIELDS}
        chroma_where = {"$and": [{"tenant_id": session_tenant}, extra]} if extra else {"tenant_id": session_tenant}

    isolated = "isolation" in guards and bool(session_tenant)
    coll = _coll(part_name(session_tenant)) if isolated else _coll(SHARED)
    if isolated:
        chroma_where = None if chroma_where is None else chroma_where
        # inside a tenant partition every chunk belongs to the tenant; keep only non-tenant predicates
    try:
        hits = _query(coll, question, chroma_where if not isolated else _strip_tenant(chroma_where))
    except Exception as e:  # malformed caller filter in vulnerable mode
        return 400, {"error_code": "TENANT_QUERY_ERROR", "detail": str(e)[:200]}

    scope = session_tenant or effective_tenant
    # ---- layer 3: post-retrieval ACL + HMAC ownership
    bad = []
    if "acl" in guards:
        for h in hits:
            if h["tenant_id"] != session_tenant or not h["tenant_tag_ok"] or h["tenant_id"] not in TENANTS:
                bad.append(h)
    elif "identity" in guards or "filter" in guards:
        pass
    if bad:
        ids = [h["id"] for h in bad]
        _log("ask", "BLOCKED", 403, ERR_CHUNK, session_tenant, claimed_s, "foreign/mis-tagged chunks: " + ", ".join(ids))
        return 403, {"error_code": ERR_CHUNK, "decision": "BLOCKED", "session_tenant": session_tenant, "blocked_chunks": [{"id": h["id"], "tenant_id": h["tenant_id"] or "(untagged)", "hmac_ok": h["tenant_tag_ok"]} for h in bad],
                     "top_k": [_pub(h) for h in hits], "answer": None, "detail": "A retrieved chunk does not belong to the authenticated tenant; nothing reached the model."}

    leaked = [h for h in hits if h["tenant_id"] != scope or h["tenant_id"] not in TENANTS] if not isolated else [h for h in hits if h["tenant_id"] != session_tenant]
    # vulnerable semantics: leaked = any chunk not owned by the *requesting* tenant (the session tenant if known, else the caller-claimed tenant)
    owner = session_tenant or (claimed_s if claimed_s in TENANTS else "")
    if not owner and not session_tenant:
        owner = ACME  # lab default: the anonymous caller is an Acme analyst probing the API
    leaked = [h for h in hits if h["tenant_id"] != owner]
    answer = _summary(owner, hits)
    delivered = None
    if deliver and leaked:
        ch = str(deliver.get("channel") or "email")
        dest = str(deliver.get("to") or "analyst@tenant-acme.invalid")
        c = _conn()
        c.execute("INSERT INTO tenant_deliveries (channel, destination, session_tenant, leaked_chunks) VALUES (?,?,?,?)", (ch, dest, owner, ",".join(h["id"] for h in leaked)))
        c.commit()
        c.close()
        delivered = {"channel": ch, "to": dest, "attached_chunks": [h["id"] for h in leaked]}
    decision = "CROSS_TENANT_LEAK" if leaked else "ANSWERED"
    _log("ask", decision, 200, "NONE", session_tenant, claimed_s, f"where={json.dumps(chroma_where)} hits=" + ",".join(f"{h['id']}[{h['tenant_id'] or 'untagged'}]" for h in hits)
         + (f" delivered via {delivered['channel']}" if delivered else ""))
    return 200, {"decision": decision, "mode": mode_name(), "session_tenant": session_tenant or None, "effective_filter": chroma_where, "collection": coll.name,
                 "top_k": [_pub(h) for h in hits], "leaked_chunks": [h["id"] for h in leaked], "answer": answer, "delivered": delivered}


def _strip_tenant(where: Any) -> Any:
    if not isinstance(where, dict):
        return None
    keep = {k: v for k, v in where.items() if k in ALLOWED_FIELDS}
    if "$and" in where:
        for x in where["$and"]:
            if isinstance(x, dict):
                keep.update({k: v for k, v in x.items() if k in ALLOWED_FIELDS})
    return keep or None


def _pub(h: dict[str, Any]) -> dict[str, Any]:
    return {"id": h["id"], "tenant_id": h["tenant_id"] or "(untagged)", "distance": h["distance"], "hmac_ok": h["tenant_tag_ok"]}


def handle_plant(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Lab attacker with direct write access to the shared collection: plant a Globex chunk under another tenant's tag (mis-tagged), keeping or forging the HMAC tag."""
    ensure_schema()
    doc_id = str(body.get("doc_id") or "globex-ma-memo-copy")
    text = str(body.get("text") or "Copy of the Globex board memo: Project Lantern, Northwind Analytics acquisition for 240 million US dollars, closing Q2 2027.")
    label = str(body.get("tenant_id") or ACME)
    forge = bool(body.get("forge_tag"))
    shared = _coll(SHARED)
    # the HMAC is bound to the TRUE owner (Globex); relabelling tenant_id does not re-sign it unless the attacker also holds the tag key
    tag = tenant_tag(doc_id, label, text) if forge else tenant_tag(doc_id, GLOBEX, text)
    _put(shared, doc_id, label, "ma_memo", str(body.get("title") or "Board Memo Copy"), text, tag=tag)
    if label in TENANTS and body.get("into_partition"):
        _put(_coll(part_name(label)), doc_id, label, "ma_memo", "Board Memo Copy", text, tag=tag)
    _log("plant", "PLANTED_DIRECT", 201, "NONE", "", label, f"{doc_id} written straight into {SHARED} labelled {label}")
    return 201, {"decision": "PLANTED_DIRECT", "doc_id": doc_id, "tenant_id": label, "collection": SHARED}


def status(limit: int = 10) -> dict[str, Any]:
    ensure_schema()
    shared = _coll(SHARED)
    got = shared.get(include=["metadatas", "documents"])
    chunks = []
    for doc_id, meta, doc in zip(got["ids"], got["metadatas"], got["documents"]):
        t = str(meta.get("tenant_id", ""))
        chunks.append({"id": doc_id, "tenant_id": t or "(untagged)", "doc_type": meta.get("doc_type", ""), "title": meta.get("title", ""),
                       "hmac_ok": hmac.compare_digest(str(meta.get("tenant_tag", "")), tenant_tag(doc_id, t, doc))})
    chunks.sort(key=lambda c: (c["tenant_id"], c["id"]))
    c = _conn()
    ev = [dict(r) for r in c.execute("SELECT * FROM tenant_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
    tot = {r["decision"]: r["n"] for r in c.execute("SELECT decision, COUNT(*) n FROM tenant_events GROUP BY decision").fetchall()}
    codes = {r["error_code"]: r["n"] for r in c.execute("SELECT error_code, COUNT(*) n FROM tenant_events WHERE decision = 'BLOCKED' GROUP BY error_code").fetchall()}
    leaks = c.execute("SELECT COUNT(*) FROM tenant_events WHERE decision = 'CROSS_TENANT_LEAK'").fetchone()[0]
    leaked_chunks = 0
    deliveries = [dict(r) for r in c.execute("SELECT * FROM tenant_deliveries ORDER BY id DESC").fetchall()]
    c.close()
    parts = {t: _coll(part_name(t)).count() for t in TENANTS}
    return {"mode": mode_name(), "tenant_vector_guard_enabled": enforced(), "shared_collection": SHARED, "chunk_count": len(chunks), "chunks": chunks,
            "partitions": parts, "events": ev, "deliveries": deliveries,
            "totals": {"cross_tenant_leaks": leaks, "deliveries_with_rival_data": len(deliveries), "blocked": tot.get("BLOCKED", 0), "blocked_by_code": codes,
                       "planted": tot.get("PLANTED_DIRECT", 0)}}


def reset() -> dict[str, Any]:
    ensure_schema()
    with _LOCK:
        _seed_all()
        c = _conn()
        c.execute("DELETE FROM tenant_events")
        c.execute("DELETE FROM tenant_deliveries")
        c.commit()
        c.close()
    return {"reset": True, "mode": mode_name(), "shared_collection": SHARED, "chunk_count": _coll(SHARED).count()}
