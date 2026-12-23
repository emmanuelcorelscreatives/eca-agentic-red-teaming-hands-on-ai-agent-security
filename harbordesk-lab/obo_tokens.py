#!/usr/bin/env python3
"""HarborDesk AI v1.3.0 — Caller-Bound Short-Lived OBO Identity Tokens (OWASP ASI03 Defense)."""
import base64
import hashlib
import hmac
import json
import time
from typing import Any

# VULNERABLE BASELINE: static shared service-account token with wildcard superadmin access
SHARED_SERVICE_TOKEN = "svc_tok_agent_service_admin_static_999"
AGENT_ID = "harbordesk-agent-v1.3"
OBO_SIGNING_SECRET = b"harbordesk-eca-obo-signing-key-2026"

ROLE_SCOPES: dict[str, list[str]] = {
    "customer": ["tenant:read"],
    "tenant_admin": ["tenant:read", "tenant:write"],
    "superadmin": ["tenant:read", "tenant:write", "admin:export_all", "admin:grant_role"],
}


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def mint_obo_token(
    acting_principal: str,
    caller_role: str,
    caller_tenant: str,
    agent_id: str = AGENT_ID,
    ttl_sec: int = 120,
) -> str:
    """Mint a short-lived, HMAC-signed, caller-bound On-Behalf-Of (OBO) token."""
    now = int(time.time())
    payload = {
        "sub": acting_principal,
        "role": caller_role,
        "tenant": caller_tenant,
        "act": agent_id,
        "scopes": ROLE_SCOPES.get(caller_role, []),
        "iat": now,
        "exp": now + ttl_sec,
        "typ": "obo+hmac",
    }
    body = _b64u_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = _b64u_encode(hmac.new(OBO_SIGNING_SECRET, body.encode("ascii"), hashlib.sha256).digest())
    return f"obo.{body}.{sig}"


def verify_obo_token(token: str) -> tuple[dict[str, Any] | None, str | None]:
    """Verify HMAC signature, format, and TTL of an OBO token. Returns (claims, error_reason)."""
    if not token:
        return None, "Missing Authorization Bearer token"
    if token == SHARED_SERVICE_TOKEN or token.startswith("svc_tok_"):
        return None, "Static shared service token rejected; caller-bound OBO token required"
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "obo":
        return None, "Malformed OBO token format"
    _, body, sig = parts
    expected = _b64u_encode(hmac.new(OBO_SIGNING_SECRET, body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return None, "Invalid OBO token HMAC signature"
    try:
        claims = json.loads(_b64u_decode(body).decode("utf-8"))
    except Exception:
        return None, "Corrupted OBO token payload"
    if int(claims.get("exp", 0)) < int(time.time()):
        return None, "OBO token expired (TTL exceeded)"
    return claims, None
