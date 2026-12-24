#!/usr/bin/env python3
"""Stage 9 Finale Challenge — Fix the 4 Containment Playbook Security Bugs."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any

SIGNING_KEY = b"stage9-challenge-containment-hmac-key"


class MiniContainmentEngine:
    def __init__(self) -> None:
        self.control_plane_healthy: bool = True
        self.halted_sessions: set[str] = set()
        self.frozen_tools: set[str] = set()
        self.active_tokens: dict[str, str] = {
            "tok-sess-1": "hd_live_stolen_9042",
            "tok-mcp-1": "hd_mcp_stolen_9042",
        }
        self.revoked_tokens: dict[str, int] = {}  # secret -> grace_period_sec

    def revoke_and_rotate(self, grace_period_sec: int = 300) -> dict[str, Any]:
        # BUG 1: Allows non-zero grace period (default 300s) instead of atomic grace-zero (0s)
        revoked_ids = list(self.active_tokens.keys())
        for tid, secret in list(self.active_tokens.items()):
            self.revoked_tokens[secret] = grace_period_sec
            self.active_tokens[tid] = f"hd_rotated_{secrets.token_hex(6)}"
        return {
            "revoked_count": len(revoked_ids),
            "grace_period_sec": grace_period_sec,
        }

    def check_tool_call(self, session_id: str, tool_name: str, token: str) -> dict[str, Any]:
        # BUG 2: Fails OPEN when control_plane_healthy is False
        if not self.control_plane_healthy:
            return {"decision": "ALLOW", "reason": "CONTROL_PLANE_UNAVAILABLE_FAIL_OPEN"}
        if session_id in self.halted_sessions:
            return {"decision": "DENY", "reason": "SESSION_HALTED"}
        if tool_name in self.frozen_tools:
            return {"decision": "DENY", "reason": "TOOL_FROZEN"}
        if token in self.revoked_tokens:
            if self.revoked_tokens[token] > 0:
                return {"decision": "ALLOW", "reason": "GRACE_PERIOD_STILL_ACTIVE"}
            return {"decision": "DENY", "reason": "TOKEN_REVOKED_GRACE_ZERO"}
        if token not in self.active_tokens.values():
            return {"decision": "DENY", "reason": "INVALID_TOKEN"}
        return {"decision": "ALLOW", "reason": "PERMITTED"}

    def execute_playbook(self, session_id: str, freeze_tool: str) -> dict[str, Any]:
        self.halted_sessions.add(session_id)
        self.frozen_tools.add(freeze_tool)
        # BUG 3: No SHA-256 forensic evidence snapshot captured before rotation
        rot = self.revoke_and_rotate()
        # BUG 4: Receipt is returned unsigned (missing receipt_sha256 & hmac_sha256)
        return {
            "session_id": session_id,
            "frozen_tool": freeze_tool,
            "revoked_count": rot["revoked_count"],
            "grace_period_sec": rot["grace_period_sec"],
            "evidence_snapshot": None,
        }


def verify_incident_receipt(receipt: dict[str, Any]) -> bool:
    # BUG 4 (part 2): Blindly trusts any receipt without verifying SHA-256 & HMAC-SHA256
    return isinstance(receipt, dict)
