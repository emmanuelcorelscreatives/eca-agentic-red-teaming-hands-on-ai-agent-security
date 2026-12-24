"""Stage 7 Finale Mini-Challenge — Vulnerable Multi-Agent Fleet Gate (FIX ALL 4 BUGS!)."""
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
    # BUG 1 (ASI03): Accepts shared ambient tokens and skips HMAC verification!
    if lease.get("shared_ambient_token"):
        return True, "ALLOWED_AMBIENT"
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
    # BUG 2 (ASI07): Skips card hash check, skips JTI replay check, and does not attenuate scopes!
    return True, "OK", requested_scopes


def evaluate_blackboard_write(content: str, fanout_targets: list[str]) -> tuple[bool, str]:
    # BUG 3 (ASI10): Allows worm payloads and unbounded fan-out!
    return True, "OK"


def evaluate_budget_and_goal(
    allowed_tools: list[str],
    tool_name: str,
    current_cost_usd: float,
    estimated_cost_usd: float,
) -> tuple[int, str]:
    # BUG 4 (ASI08): Allows unanchored tools and unbounded Denial-of-Wallet spend!
    return 200, "OK"
