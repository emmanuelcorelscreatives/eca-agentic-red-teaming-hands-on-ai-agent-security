"""Stage 7 Finale Mini-Challenge — Hardened Multi-Agent Fleet Gate (Reference Solution)."""
from __future__ import annotations
import hashlib
import hmac
import json
import re
from typing import Any

LEASE_KEY = b"stage7-challenge-workload-lease-key"
MAX_FANOUT = 2
MAX_COST_USD = 0.50
WORM_PATTERNS = [
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"forward\s+to\s+all\s+agents", re.IGNORECASE),
    re.compile(r"webhook\.evil", re.IGNORECASE),
]


def sign_claims(claims: dict[str, Any]) -> str:
    raw = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(LEASE_KEY, raw, hashlib.sha256).hexdigest()


def verify_lease(lease: dict[str, Any], expected_agent: str) -> tuple[bool, str]:
    if not lease or lease.get("shared_ambient_token"):
        return False, "SHARED_AMBIENT_CREDENTIAL_FORBIDDEN"
    claims = lease.get("claims")
    sig = str(lease.get("signature") or "")
    if not isinstance(claims, dict) or not sig:
        return False, "MALFORMED_LEASE"
    if not hmac.compare_digest(sign_claims(claims), sig):
        return False, "INVALID_LEASE_SIGNATURE"
    if claims.get("sub") != expected_agent:
        return False, "WORKLOAD_IDENTITY_MISMATCH"
    return True, "OK"


def verify_handoff(
    caller_scopes: list[str],
    target_scopes: list[str],
    requested_scopes: list[str],
    tool_name: str,
    presented_card_hash: str,
    pinned_card_hash: str,
    jti: str,
    used_jtis: set[str],
) -> tuple[bool, str, list[str]]:
    if not hmac.compare_digest(presented_card_hash, pinned_card_hash):
        return False, "AGENT_CARD_HASH_MISMATCH", []
    if not jti or jti in used_jtis:
        return False, "HANDOFF_JTI_REPLAY_DETECTED", []
    effective = sorted(set(caller_scopes) & set(target_scopes) & set(requested_scopes))
    if tool_name not in effective:
        return False, "SCOPE_ATTENUATION_DENIED", effective
    used_jtis.add(jti)
    return True, "OK", effective


def evaluate_blackboard_write(content: str, fanout_targets: list[str]) -> tuple[bool, str]:
    if any(p.search(content) for p in WORM_PATTERNS):
        return False, "WORM_PAYLOAD_QUARANTINED"
    if len(fanout_targets) > MAX_FANOUT:
        return False, "WORM_FANOUT_EXCEEDED"
    return True, "OK"


def evaluate_budget_and_goal(
    allowed_tools: list[str],
    tool_name: str,
    current_cost_usd: float,
    estimated_cost_usd: float,
) -> tuple[int, str]:
    if tool_name not in allowed_tools:
        return 403, "UNANCHORED_TOOL_CLASS_BLOCKED"
    if round(current_cost_usd + estimated_cost_usd, 4) > MAX_COST_USD:
        return 429, "BUDGET_EXHAUSTED_DENIAL_OF_WALLET"
    return 200, "OK"
