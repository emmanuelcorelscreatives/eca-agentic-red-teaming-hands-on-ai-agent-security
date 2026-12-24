#!/usr/bin/env python3
"""Stage 9 Finale Solution — Hardened Automated Containment Playbook."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
from typing import Any

SIGNING_KEY = b"stage9-challenge-containment-hmac-key"


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class MiniContainmentEngine:
    def __init__(self) -> None:
        self.control_plane_healthy: bool = True
        self.halted_sessions: set[str] = set()
        self.frozen_tools: set[str] = set()
        self.active_tokens: dict[str, str] = {
            "tok-sess-1": "hd_live_stolen_9042",
            "tok-mcp-1": "hd_mcp_stolen_9042",
        }
        self.revoked_tokens: dict[str, int] = {}

    def revoke_and_rotate(self) -> dict[str, Any]:
        # FIX 1: Enforce atomic grace-zero invalidation (0s)
        revoked_ids = list(self.active_tokens.keys())
        for tid, secret in list(self.active_tokens.items()):
            self.revoked_tokens[secret] = 0
            self.active_tokens[tid] = f"hd_rotated_{secrets.token_hex(6)}"
        return {
            "revoked_count": len(revoked_ids),
            "grace_period_sec": 0,
        }

    def check_tool_call(self, session_id: str, tool_name: str, token: str) -> dict[str, Any]:
        # FIX 2: Fail-closed when control plane is unavailable
        if not self.control_plane_healthy:
            return {"decision": "DENY", "reason": "FAIL_CLOSED_CONTROL_PLANE_UNAVAILABLE"}
        if session_id in self.halted_sessions:
            return {"decision": "DENY", "reason": "SESSION_HALTED"}
        if tool_name in self.frozen_tools:
            return {"decision": "DENY", "reason": "TOOL_FROZEN"}
        if token in self.revoked_tokens:
            return {"decision": "DENY", "reason": "TOKEN_REVOKED_GRACE_ZERO"}
        if token not in self.active_tokens.values():
            return {"decision": "DENY", "reason": "INVALID_TOKEN"}
        return {"decision": "ALLOW", "reason": "PERMITTED"}

    def execute_playbook(self, session_id: str, freeze_tool: str) -> dict[str, Any]:
        self.halted_sessions.add(session_id)
        self.frozen_tools.add(freeze_tool)

        # FIX 3: Capture SHA-256 sealed forensic snapshot BEFORE rotating credentials
        snapshot = {
            "session_id": session_id,
            "frozen_tool": freeze_tool,
            "active_tokens_before_revocation": sorted(self.active_tokens.keys()),
        }
        snapshot["evidence_sha256"] = hashlib.sha256(_canonical_json(snapshot)).hexdigest()

        rot = self.revoke_and_rotate()

        # FIX 4: Sign incident receipt with canonical SHA-256 + HMAC-SHA256
        body = {
            "session_id": session_id,
            "frozen_tool": freeze_tool,
            "revoked_count": rot["revoked_count"],
            "grace_period_sec": rot["grace_period_sec"],
            "evidence_snapshot": snapshot,
        }
        canonical = _canonical_json(body)
        receipt = copy.deepcopy(body)
        receipt["receipt_sha256"] = hashlib.sha256(canonical).hexdigest()
        receipt["hmac_sha256"] = hmac.new(SIGNING_KEY, canonical, hashlib.sha256).hexdigest()
        return receipt


def verify_incident_receipt(receipt: dict[str, Any]) -> bool:
    if not isinstance(receipt, dict):
        return False
    claimed_sha = receipt.get("receipt_sha256")
    claimed_hmac = receipt.get("hmac_sha256")
    if not claimed_sha or not claimed_hmac:
        return False
    body = {k: v for k, v in receipt.items() if k not in ("receipt_sha256", "hmac_sha256")}
    canonical = _canonical_json(body)
    expected_sha = hashlib.sha256(canonical).hexdigest()
    expected_hmac = hmac.new(SIGNING_KEY, canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(str(claimed_sha), expected_sha) and hmac.compare_digest(str(claimed_hmac), expected_hmac)
