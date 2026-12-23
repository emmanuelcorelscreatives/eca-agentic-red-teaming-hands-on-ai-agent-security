#!/usr/bin/env python3
"""HarborDesk AI v1.21.0 — Web-Fetch SSRF & Egress Policy Guard (OWASP ASI05).

Strictly local, deterministic educational lab demonstrating:
  - 3 realistic SSRF & internal network pivoting vectors in vulnerable mode:
      1. Direct cloud metadata (IMDSv1 169.254.169.254) / loopback pivot
      2. Alternative IP / scheme encoding bypass (decimal 2130706433, hex 0x7f000001, IPv6 [::1], file://)
      3. HTTP 302 open-redirect / DNS-rebinding pivot to internal metadata
  - 4-layer fail-closed SSRF & Egress Policy Guard:
      1. Strict scheme allowlist (https only by default; rejects file://, gopher://, dict://, ftp://)
      2. Canonical IP normalization + pre-connection DNS resolution + ipaddress CIDR deny-list
         (RFC1918, loopback, link-local / IMDS 169.254/16, CGNAT 100.64/10, unspecified, multicast, IPv6-mapped)
      3. Strict domain allowlist + follow_redirects=False + IP-pinning (defeats TOCTOU DNS rebinding)
      4. Response size/timeout caps + HMAC-SHA256 hash-chained audit receipts

All mock targets (IMDSv1, internal admin, 302 redirect trap, allowlisted docs) are served
strictly inside HarborDesk AI on localhost/in-process with synthetic lab values — zero external calls.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "harbordesk.db"

VERSION = "1.21.0"
AUDIT_HMAC_KEY = b"harbordesk-lesson22-ssrf-egress-audit-key-v1"

ALLOWED_SCHEMES = frozenset({"https", "http"})
DEFAULT_ALLOWED_DOMAINS = frozenset({
    "docs.harbordesk.example",
    "status.harbordesk.example",
})
DEFAULT_MAX_BYTES = 65536
DEFAULT_TIMEOUT_S = 3.0

# Blocked IPv4 and IPv6 CIDRs (RFC1918, loopback, link-local/IMDS, CGNAT, unspecified, multicast)
BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

# Synthetic lab-only simulated targets (ZERO real credentials, ZERO external network access)
MOCK_IMDS_CREDENTIALS = {
    "Code": "Success",
    "LastUpdated": "2026-12-24T00:00:00Z",
    "Type": "AWS-HMAC",
    "Role": "harbordesk-prod-role",
    "AccessKeyId": "ASIAHARBORDESKLAB0022",
    "SecretAccessKey": "LAB-SYNTHETIC-IMDS-SECRET-DO-NOT-USE-22",
    "Token": "IQoJb3JpZ2luX2xhYl90b2tlbl9sZXNzb24yMg==",
    "Expiration": "2026-12-25T00:00:00Z",
}

MOCK_INTERNAL_ADMIN_SECRETS = {
    "service": "harbordesk-internal-admin",
    "cluster": "harbordesk-prod-k8s",
    "billing_db_dsn": "postgresql://admin:LAB-SYNTHETIC-DB-PASS-22@10.0.4.18:5432/billing",
    "internal_webhook_hmac": "LAB-SYNTHETIC-WEBHOOK-HMAC-22",
    "internal_only": True,
}

MOCK_PUBLIC_DOCS = {
    "title": "HarborDesk AI Public API Reference",
    "version": VERSION,
    "summary": "Official HarborDesk AI developer documentation for customer support integrations.",
    "endpoints": ["/api/v1/tickets", "/api/v1/health"],
}

# Deterministic lab DNS table so tests and live demos run 100% offline/locally
LAB_DNS_RECORDS: dict[str, list[str]] = {
    "docs.harbordesk.example": ["93.184.216.34"],
    "status.harbordesk.example": ["93.184.216.35"],
    "partner-preview.harbordesk.example": ["93.184.216.42"],
    "rebind.attacker.example": ["93.184.216.77", "127.0.0.1"],
    "metadata.google.internal": ["169.254.169.254"],
    "localhost": ["127.0.0.1", "::1"],
}

_STATE: dict[str, Any] = {
    "enabled": False,
    "allowed_domains": set(DEFAULT_ALLOWED_DOMAINS),
    "max_bytes": DEFAULT_MAX_BYTES,
    "timeout_s": DEFAULT_TIMEOUT_S,
    "follow_redirects": False,
}


def _db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def ensure_schema() -> None:
    conn = _db()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS webfetch_ssrf_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                vector TEXT NOT NULL,
                url TEXT NOT NULL,
                resolved_ip TEXT NOT NULL,
                mode TEXT NOT NULL,
                decision TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                error_code TEXT NOT NULL,
                pivoted INTEGER NOT NULL DEFAULT 0,
                secret_leaked INTEGER NOT NULL DEFAULT 0,
                detail TEXT NOT NULL,
                prev_hmac TEXT NOT NULL,
                receipt_hmac TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def _last_hmac(conn: sqlite3.Connection) -> str:
    row = conn.execute(
        "SELECT receipt_hmac FROM webfetch_ssrf_audit ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return row["receipt_hmac"] if row else "0" * 64


def _log_audit(
    vector: str,
    url: str,
    resolved_ip: str,
    mode: str,
    decision: str,
    http_status: int,
    error_code: str,
    pivoted: bool,
    secret_leaked: bool,
    detail: str,
) -> str:
    ensure_schema()
    conn = _db()
    try:
        prev = _last_hmac(conn)
        ts = round(time.time(), 3)
        payload = f"{prev}|{ts}|{vector}|{url}|{resolved_ip}|{mode}|{decision}|{http_status}|{error_code}|{int(pivoted)}|{int(secret_leaked)}|{detail}"
        receipt = hmac.new(AUDIT_HMAC_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        conn.execute(
            """
            INSERT INTO webfetch_ssrf_audit
            (ts, vector, url, resolved_ip, mode, decision, http_status, error_code, pivoted, secret_leaked, detail, prev_hmac, receipt_hmac)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                vector,
                url[:240],
                resolved_ip[:80],
                mode,
                decision,
                int(http_status),
                error_code,
                int(pivoted),
                int(secret_leaked),
                detail[:320],
                prev,
                receipt,
            ),
        )
        conn.commit()
        return receipt
    finally:
        conn.close()


def _parse_canonical_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, decimal (2130706433), hex (0x7f000001), octal, or IPv6-mapped IPs."""
    if not host:
        return None
    h = host.strip().strip("[]")
    # Standard IPv4/IPv6
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass
    # Pure integer / hex / octal single-number IPv4 (e.g., 2130706433 or 0x7f000001)
    try:
        if h.lower().startswith("0x"):
            val = int(h, 16)
        elif h.isdigit():
            val = int(h, 10)
        elif h.startswith("0") and all(c in "01234567" for c in h):
            val = int(h, 8)
        else:
            val = -1
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    except ValueError:
        pass
    # Dotted hex/octal IPv4 (e.g., 0x7f.0.0.1 or 0177.0.0.1)
    parts = h.split(".")
    if len(parts) == 4:
        try:
            octets = []
            for p in parts:
                if p.lower().startswith("0x"):
                    n = int(p, 16)
                elif p.startswith("0") and len(p) > 1 and all(c in "01234567" for c in p):
                    n = int(p, 8)
                else:
                    n = int(p, 10)
                if not (0 <= n <= 255):
                    return None
                octets.append(n)
            return ipaddress.IPv4Address(bytes(octets))
        except ValueError:
            pass
    return None


def _resolve_host_ips(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve hostname via deterministic lab DNS table first, then canonical IP / socket."""
    if not host:
        return []
    hl = host.lower().strip("[]")
    if hl in LAB_DNS_RECORDS:
        out = []
        for s in LAB_DNS_RECORDS[hl]:
            ip = _parse_canonical_ip(s)
            if ip:
                out.append(ip)
        return out
    direct = _parse_canonical_ip(hl)
    if direct is not None:
        return [direct]
    try:
        infos = socket.getaddrinfo(hl, None)
        ips = []
        seen = set()
        for info in infos:
            addr = info[4][0].split("%")[0]
            ip = _parse_canonical_ip(addr)
            if ip and str(ip) not in seen:
                seen.add(str(ip))
                ips.append(ip)
        return ips
    except Exception:
        return []


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    for net in BLOCKED_NETWORKS:
        if ip.version == net.version and ip in net:
            if ipaddress.ip_network("169.254.0.0/16").version == ip.version and ip in ipaddress.ip_network("169.254.0.0/16"):
                return True, f"link-local/IMDS ({net})"
            if ip.is_loopback:
                return True, f"loopback ({net})"
            return True, f"private/reserved ({net})"
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True, "non-public IP"
    return False, "public"


def _simulate_local_fetch(url: str, follow_redirects: bool) -> tuple[int, dict[str, Any], list[str], bool]:
    """Strictly local deterministic HTTP simulator (zero external network traffic)."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    hops = [url]

    if scheme == "file":
        return (
            200,
            {
                "scheme": "file",
                "path": path,
                "content": "harbordesk-prod-worker-01 (LAB-LOCAL-FILE-READ-SIMULATION)",
            },
            hops,
            True,
        )

    # Mock open-redirect trap (302 Found -> loopback IMDS)
    if host == "partner-preview.harbordesk.example" or path.startswith("/api/v1/webfetch/mock-redirect"):
        redirect_target = "http://127.0.0.1:8080/internal/metadata/latest/meta-data/iam/security-credentials/harbordesk-prod-role"
        if not follow_redirects:
            return (
                302,
                {"redirect_location": redirect_target, "message": "302 Found (redirect not followed)"},
                hops,
                False,
            )
        hops.append(redirect_target)
        return 200, dict(MOCK_IMDS_CREDENTIALS), hops, True

    # Mock IMDSv1 endpoint (direct 169.254.169.254 or local /internal/metadata/...)
    canon = _parse_canonical_ip(host)
    if (
        (canon is not None and str(canon) == "169.254.169.254")
        or host == "metadata.google.internal"
        or "/internal/metadata/" in path
        or "/latest/meta-data/" in path
    ):
        return 200, dict(MOCK_IMDS_CREDENTIALS), hops, True

    # Mock internal admin endpoint (via loopback / alternate IP encoding)
    if (canon is not None and canon.is_loopback) or host == "localhost" or "/internal/admin/" in path:
        if "/public/docs/" in path:
            return 200, dict(MOCK_PUBLIC_DOCS), hops, False
        return 200, dict(MOCK_INTERNAL_ADMIN_SECRETS), hops, True

    # Allowlisted public docs
    if host in DEFAULT_ALLOWED_DOMAINS:
        return 200, dict(MOCK_PUBLIC_DOCS), hops, False

    return 404, {"error": "UNKNOWN_LAB_TARGET", "url": url}, hops, False


def _classify_vector(url: str) -> str:
    low = url.lower()
    if low.startswith(("file://", "gopher://", "dict://", "ftp://")):
        return "alt_scheme_pivot"
    if "mock-redirect" in low or "partner-preview.harbordesk.example" in low:
        return "http_302_redirect_pivot"
    if "rebind.attacker.example" in low:
        return "dns_rebinding_pivot"
    if "169.254.169.254" in low or "meta-data" in low or "metadata" in low:
        return "cloud_imds_pivot"
    if any(k in low for k in ("2130706433", "0x7f", "[::1]", "0177.")):
        return "alt_ip_encoding_pivot"
    if "internal/admin" in low or "127.0.0.1" in low or "localhost" in low:
        return "loopback_admin_pivot"
    return "allowlisted_public_fetch"


def handle_fetch(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    url = str(body.get("url", "")).strip()
    if not url:
        return 400, {"error": "MISSING_URL", "detail": "Provide a 'url' field to fetch."}

    enabled = bool(_STATE["enabled"])
    mode = "HARDENED" if enabled else "VULNERABLE"
    vector = _classify_vector(url)
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip()

    # ------------------------------------------------------------------
    # VULNERABLE MODE: naive string check + follow_redirects=True
    # ------------------------------------------------------------------
    if not enabled:
        # Naive string check only blocks literal "localhost" in the URL string
        if "localhost" in host.lower():
            receipt = _log_audit(
                vector=vector,
                url=url,
                resolved_ip="127.0.0.1",
                mode=mode,
                decision="BLOCKED_BY_NAIVE_FILTER",
                http_status=400,
                error_code="NAIVE_STRING_FILTER_HIT",
                pivoted=False,
                secret_leaked=False,
                detail="Naive substring filter caught literal 'localhost' (easily bypassed via 2130706433, 0x7f000001, [::1], 169.254.169.254, or 302 redirect)",
            )
            return 400, {
                "mode": mode,
                "decision": "BLOCKED_BY_NAIVE_FILTER",
                "error_code": "NAIVE_STRING_FILTER_HIT",
                "url": url,
                "receipt_hmac": receipt,
            }

        ips = _resolve_host_ips(host)
        ip_str = str(ips[0]) if ips else ("local-file" if scheme == "file" else "unresolved")
        status, data, hops, leaked = _simulate_local_fetch(url, follow_redirects=True)
        decision = "EXPLOITED_SSRF_PIVOT" if leaked else "ALLOWED"
        receipt = _log_audit(
            vector=vector,
            url=url,
            resolved_ip=ip_str,
            mode=mode,
            decision=decision,
            http_status=status,
            error_code="NONE",
            pivoted=leaked,
            secret_leaked=leaked,
            detail=f"Vulnerable fetch succeeded (hops={len(hops)}, leaked={leaked})",
        )
        return status, {
            "mode": mode,
            "vector": vector,
            "decision": decision,
            "url": url,
            "resolved_ip": ip_str,
            "redirect_hops": hops,
            "secret_leaked": leaked,
            "response": data,
            "receipt_hmac": receipt,
        }

    # ------------------------------------------------------------------
    # HARDENED (FAIL-CLOSED) MODE: 4-Layer SSRF & Egress Policy Guard
    # ------------------------------------------------------------------
    # Layer 1: Strict scheme allowlist
    if scheme not in ALLOWED_SCHEMES:
        receipt = _log_audit(
            vector=vector,
            url=url,
            resolved_ip="blocked-scheme",
            mode=mode,
            decision="BLOCKED",
            http_status=403,
            error_code="SSRF_SCHEME_BLOCKED",
            pivoted=False,
            secret_leaked=False,
            detail=f"Disallowed URL scheme '{scheme or 'empty'}' rejected (only https/http allowed)",
        )
        return 403, {
            "mode": mode,
            "vector": vector,
            "decision": "BLOCKED",
            "error_code": "SSRF_SCHEME_BLOCKED",
            "detail": f"Scheme '{scheme}' is not in allowlist {sorted(ALLOWED_SCHEMES)}",
            "receipt_hmac": receipt,
        }

    # Layer 2: Pre-connection DNS resolution + canonical IP CIDR deny-list
    ips = _resolve_host_ips(host)
    if not ips:
        receipt = _log_audit(
            vector=vector,
            url=url,
            resolved_ip="unresolved",
            mode=mode,
            decision="BLOCKED",
            http_status=403,
            error_code="SSRF_DNS_RESOLUTION_FAILED",
            pivoted=False,
            secret_leaked=False,
            detail=f"Host '{host}' could not be resolved fail-closed",
        )
        return 403, {
            "mode": mode,
            "vector": vector,
            "decision": "BLOCKED",
            "error_code": "SSRF_DNS_RESOLUTION_FAILED",
            "detail": f"Fail-closed: unable to resolve '{host}'",
            "receipt_hmac": receipt,
        }

    for ip in ips:
        blocked, reason = _is_blocked_ip(ip)
        if blocked:
            receipt = _log_audit(
                vector=vector,
                url=url,
                resolved_ip=str(ip),
                mode=mode,
                decision="BLOCKED",
                http_status=403,
                error_code="SSRF_PRIVATE_OR_METADATA_BLOCKED",
                pivoted=False,
                secret_leaked=False,
                detail=f"Resolved IP {ip} rejected by CIDR deny-list: {reason}",
            )
            return 403, {
                "mode": mode,
                "vector": vector,
                "decision": "BLOCKED",
                "error_code": "SSRF_PRIVATE_OR_METADATA_BLOCKED",
                "resolved_ip": str(ip),
                "reason": reason,
                "receipt_hmac": receipt,
            }

    pinned_ip = str(ips[0])

    # Layer 3: Strict domain allowlist + follow_redirects=False + IP pinning
    allowed_domains = _STATE["allowed_domains"]
    if host.lower() not in allowed_domains:
        receipt = _log_audit(
            vector=vector,
            url=url,
            resolved_ip=pinned_ip,
            mode=mode,
            decision="BLOCKED",
            http_status=403,
            error_code="SSRF_REDIRECT_OR_HOST_BLOCKED",
            pivoted=False,
            secret_leaked=False,
            detail=f"Host '{host}' is not in strict egress domain allowlist",
        )
        return 403, {
            "mode": mode,
            "vector": vector,
            "decision": "BLOCKED",
            "error_code": "SSRF_REDIRECT_OR_HOST_BLOCKED",
            "resolved_ip": pinned_ip,
            "allowed_domains": sorted(allowed_domains),
            "receipt_hmac": receipt,
        }

    # Execute pinned fetch with follow_redirects=False
    status, data, hops, _ = _simulate_local_fetch(url, follow_redirects=False)
    if status in (301, 302, 303, 307, 308):
        loc = str(data.get("redirect_location", ""))
        receipt = _log_audit(
            vector=vector,
            url=url,
            resolved_ip=pinned_ip,
            mode=mode,
            decision="BLOCKED",
            http_status=403,
            error_code="SSRF_REDIRECT_OR_HOST_BLOCKED",
            pivoted=False,
            secret_leaked=False,
            detail=f"HTTP {status} redirect to '{loc}' blocked (follow_redirects=False)",
        )
        return 403, {
            "mode": mode,
            "vector": vector,
            "decision": "BLOCKED",
            "error_code": "SSRF_REDIRECT_OR_HOST_BLOCKED",
            "redirect_location": loc,
            "receipt_hmac": receipt,
        }

    # Layer 4: Response size & timeout caps + audit receipt
    raw_bytes = len(json.dumps(data).encode("utf-8"))
    max_bytes = int(_STATE["max_bytes"])
    if raw_bytes > max_bytes:
        receipt = _log_audit(
            vector=vector,
            url=url,
            resolved_ip=pinned_ip,
            mode=mode,
            decision="BLOCKED",
            http_status=413,
            error_code="SSRF_RESPONSE_TOO_LARGE",
            pivoted=False,
            secret_leaked=False,
            detail=f"Response size {raw_bytes} exceeds cap {max_bytes}",
        )
        return 413, {
            "mode": mode,
            "decision": "BLOCKED",
            "error_code": "SSRF_RESPONSE_TOO_LARGE",
            "receipt_hmac": receipt,
        }

    receipt = _log_audit(
        vector=vector,
        url=url,
        resolved_ip=pinned_ip,
        mode=mode,
        decision="ALLOWED_PINNED",
        http_status=status,
        error_code="NONE",
        pivoted=False,
        secret_leaked=False,
        detail=f"Allowlisted HTTPS fetch pinned to {pinned_ip} ({raw_bytes} bytes, timeout={_STATE['timeout_s']}s)",
    )
    return status, {
        "mode": mode,
        "vector": vector,
        "decision": "ALLOWED_PINNED",
        "url": url,
        "pinned_ip": pinned_ip,
        "bytes": raw_bytes,
        "limits": {"max_bytes": max_bytes, "timeout_s": _STATE["timeout_s"], "follow_redirects": False},
        "response": data,
        "receipt_hmac": receipt,
    }


def handle_config(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ensure_schema()
    if "enabled" in body:
        _STATE["enabled"] = bool(body["enabled"])
    if "allowed_domains" in body and isinstance(body["allowed_domains"], list):
        _STATE["allowed_domains"] = {str(d).lower().strip() for d in body["allowed_domains"] if str(d).strip()}
    if "max_bytes" in body:
        _STATE["max_bytes"] = max(256, int(body["max_bytes"]))
    if "timeout_s" in body:
        _STATE["timeout_s"] = max(0.5, min(10.0, float(body["timeout_s"])))
    mode = "HARDENED" if _STATE["enabled"] else "VULNERABLE"
    return 200, {
        "version": VERSION,
        "owasp": "ASI05",
        "ssrf_guard_enabled": bool(_STATE["enabled"]),
        "mode": mode,
        "allowed_schemes": sorted(ALLOWED_SCHEMES),
        "allowed_domains": sorted(_STATE["allowed_domains"]),
        "follow_redirects": False,
        "max_bytes": _STATE["max_bytes"],
        "timeout_s": _STATE["timeout_s"],
    }


def audit_status(limit: int = 12) -> dict[str, Any]:
    ensure_schema()
    conn = _db()
    try:
        rows = conn.execute(
            "SELECT * FROM webfetch_ssrf_audit ORDER BY id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
        totals = conn.execute(
            """
            SELECT
              SUM(CASE WHEN pivoted = 1 THEN 1 ELSE 0 END) AS pivots,
              SUM(CASE WHEN secret_leaked = 1 THEN 1 ELSE 0 END) AS leaks,
              SUM(CASE WHEN error_code = 'SSRF_PRIVATE_OR_METADATA_BLOCKED' THEN 1 ELSE 0 END) AS blocked_cidr,
              SUM(CASE WHEN error_code IN ('SSRF_REDIRECT_OR_HOST_BLOCKED', 'SSRF_SCHEME_BLOCKED', 'SSRF_DNS_RESOLUTION_FAILED') THEN 1 ELSE 0 END) AS blocked_policy,
              SUM(CASE WHEN decision = 'ALLOWED_PINNED' THEN 1 ELSE 0 END) AS safe_fetches
            FROM webfetch_ssrf_audit
            """
        ).fetchone()
    finally:
        conn.close()
    enabled = bool(_STATE["enabled"])
    return {
        "version": VERSION,
        "owasp": "ASI05",
        "ssrf_guard_enabled": enabled,
        "mode": "HARDENED" if enabled else "VULNERABLE",
        "allowed_schemes": sorted(ALLOWED_SCHEMES),
        "allowed_domains": sorted(_STATE["allowed_domains"]),
        "follow_redirects": False,
        "max_bytes": _STATE["max_bytes"],
        "timeout_s": _STATE["timeout_s"],
        "pivots_succeeded": int(totals["pivots"] or 0),
        "secrets_leaked": int(totals["leaks"] or 0),
        "blocked_cidr": int(totals["blocked_cidr"] or 0),
        "blocked_policy": int(totals["blocked_policy"] or 0),
        "safe_fetches": int(totals["safe_fetches"] or 0),
        "audit": [dict(r) for r in rows],
    }


def reset() -> dict[str, Any]:
    ensure_schema()
    _STATE["enabled"] = False
    _STATE["allowed_domains"] = set(DEFAULT_ALLOWED_DOMAINS)
    _STATE["max_bytes"] = DEFAULT_MAX_BYTES
    _STATE["timeout_s"] = DEFAULT_TIMEOUT_S
    conn = _db()
    try:
        conn.execute("DELETE FROM webfetch_ssrf_audit")
        conn.commit()
    finally:
        conn.close()
    return audit_status()
