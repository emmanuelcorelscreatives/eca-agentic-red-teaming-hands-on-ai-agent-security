#!/usr/bin/env python3
"""HarborDesk AI v1.35.0 — Kill Switches, Credential Rotation & Automated Containment Playbooks.

Stage 9 Finale (Lesson 36): OWASP ASI02 / ASI03 / ASI05 / ASI10,
MITRE ATLAS AML.T0048 / AML.T0051 / AML.T0057, NIST IR 8596.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

CONTAINMENT_SIGNING_KEY = b"harbordesk-containment-receipt-hmac-v1.35.0-2027"

KILL_SWITCH_TIERS = {
    "TIER_1_SESSION_HALT": {
        "level": 1,
        "scope": "session",
        "description": "Immediately halts a single compromised agent session.",
    },
    "TIER_2_TOOL_FREEZE": {
        "level": 2,
        "scope": "tool",
        "description": "Freezes high-risk MCP tools or tool scopes fleet-wide.",
    },
    "TIER_3_TENANT_QUARANTINE": {
        "level": 3,
        "scope": "tenant",
        "description": "Quarantines an affected tenant while keeping other tenants online.",
    },
    "TIER_4_GLOBAL_CIRCUIT_BREAKER": {
        "level": 4,
        "scope": "global",
        "description": "Emergency global E-stop halting all autonomous agent execution.",
    },
}

PLAYBOOK_CATALOG: dict[str, dict[str, Any]] = {
    "PB-01-EXFIL-CONTAINMENT": {
        "name": "Automated Exfiltration Containment",
        "trigger_alert": "HIGH_RISK_DATA_EXFILTRATION",
        "owasp": ["ASI02", "ASI03", "ASI10"],
        "mitre_atlas": ["AML.T0048", "AML.T0051", "AML.T0057"],
        "kill_switch_tier": "TIER_1_SESSION_HALT",
        "freeze_tools": ["export_customer_records", "send_external_webhook"],
        "rotate_scopes": ["agent_session_token", "mcp_server_token", "downstream_db_api_key"],
        "steps": [
            "isolate_session",
            "revoke_active_tokens",
            "snapshot_evidence",
            "rotate_downstream_secrets",
            "emit_signed_receipt",
        ],
    },
    "PB-02-CREDENTIAL-COMPROMISE": {
        "name": "Credential Compromise & MCP Token Rotation",
        "trigger_alert": "STOLEN_MCP_OR_API_TOKEN",
        "owasp": ["ASI03", "ASI05"],
        "mitre_atlas": ["AML.T0051", "AML.T0057"],
        "kill_switch_tier": "TIER_2_TOOL_FREEZE",
        "freeze_tools": ["export_customer_records", "shell_exec", "issue_refund"],
        "rotate_scopes": ["agent_session_token", "mcp_server_token", "downstream_db_api_key", "webhook_signing_secret"],
        "steps": [
            "isolate_session",
            "revoke_active_tokens",
            "snapshot_evidence",
            "rotate_downstream_secrets",
            "emit_signed_receipt",
        ],
    },
    "PB-03-TENANT-BREACH": {
        "name": "Tenant-Wide Quarantine & Secret Rotation",
        "trigger_alert": "CROSS_SESSION_TENANT_COMPROMISE",
        "owasp": ["ASI02", "ASI03", "ASI10"],
        "mitre_atlas": ["AML.T0048", "AML.T0057"],
        "kill_switch_tier": "TIER_3_TENANT_QUARANTINE",
        "freeze_tools": ["export_customer_records", "send_external_webhook"],
        "rotate_scopes": ["agent_session_token", "mcp_server_token", "downstream_db_api_key", "webhook_signing_secret"],
        "steps": [
            "isolate_session",
            "revoke_active_tokens",
            "snapshot_evidence",
            "rotate_downstream_secrets",
            "emit_signed_receipt",
        ],
    },
    "PB-04-GLOBAL-ESTOP": {
        "name": "Global Emergency Circuit Breaker (E-Stop)",
        "trigger_alert": "FLEET_WIDE_ROGUE_CASCADE",
        "owasp": ["ASI05", "ASI10"],
        "mitre_atlas": ["AML.T0048", "AML.T0057"],
        "kill_switch_tier": "TIER_4_GLOBAL_CIRCUIT_BREAKER",
        "freeze_tools": ["export_customer_records", "shell_exec", "send_external_webhook", "issue_refund"],
        "rotate_scopes": ["agent_session_token", "mcp_server_token", "downstream_db_api_key", "webhook_signing_secret"],
        "steps": [
            "isolate_session",
            "revoke_active_tokens",
            "snapshot_evidence",
            "rotate_downstream_secrets",
            "emit_signed_receipt",
        ],
    },
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_receipt(receipt_body: dict[str, Any], key: bytes = CONTAINMENT_SIGNING_KEY) -> dict[str, Any]:
    """Attach canonical SHA-256 digest and HMAC-SHA256 signature to an incident receipt."""
    body = copy.deepcopy(receipt_body)
    body.pop("receipt_sha256", None)
    body.pop("hmac_sha256", None)
    canonical = _canonical_json(body)
    digest = _sha256_hex(canonical)
    sig = hmac.new(key, canonical, hashlib.sha256).hexdigest()
    signed = copy.deepcopy(body)
    signed["receipt_sha256"] = digest
    signed["hmac_sha256"] = sig
    return signed


def verify_receipt(receipt: dict[str, Any], key: bytes = CONTAINMENT_SIGNING_KEY) -> dict[str, Any]:
    """Verify SHA-256 digest and HMAC-SHA256 signature on a containment receipt."""
    if not isinstance(receipt, dict):
        return {"verified": False, "reason": "INVALID_RECEIPT_FORMAT", "tamper_flags": ["NOT_A_DICT"]}
    claimed_sha = receipt.get("receipt_sha256")
    claimed_hmac = receipt.get("hmac_sha256")
    if not claimed_sha or not claimed_hmac:
        return {"verified": False, "reason": "MISSING_SIGNATURE_FIELDS", "tamper_flags": ["UNSIGNED_RECEIPT"]}
    body = {k: v for k, v in receipt.items() if k not in ("receipt_sha256", "hmac_sha256")}
    canonical = _canonical_json(body)
    expected_sha = _sha256_hex(canonical)
    expected_hmac = hmac.new(key, canonical, hashlib.sha256).hexdigest()
    tamper_flags: list[str] = []
    if not hmac.compare_digest(str(claimed_sha), expected_sha):
        tamper_flags.append("RECEIPT_DIGEST_MISMATCH")
    if not hmac.compare_digest(str(claimed_hmac), expected_hmac):
        tamper_flags.append("HMAC_SIGNATURE_MISMATCH")
    verified = len(tamper_flags) == 0
    return {
        "verified": verified,
        "reason": "RECEIPT_SIGNATURE_VALID" if verified else "RECEIPT_TAMPER_DETECTED",
        "tamper_flags": tamper_flags,
        "expected_sha256": expected_sha,
        "claimed_sha256": claimed_sha,
    }


def tamper_receipt_demo(receipt: dict[str, Any]) -> dict[str, Any]:
    """Simulate an attacker tampering with a signed incident receipt to hide revoked tokens."""
    tampered = copy.deepcopy(receipt)
    tampered["revoked_token_count"] = 0
    tampered["containment_status"] = "NO_ACTION_TAKEN"
    return tampered


@dataclass
class CredentialRecord:
    token_id: str
    scope: str
    tenant_id: str
    session_id: str
    secret_value: str
    version: int
    ttl_seconds: int
    status: str = "ACTIVE"
    issued_at: str = field(default_factory=_utc_now)
    revoked_at: str | None = None
    grace_until_epoch: float | None = None

    def public_view(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "scope": self.scope,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "secret_prefix": self.secret_value[:14] + "...",
            "secret_sha256": _sha256_hex(self.secret_value.encode("utf-8"))[:16],
            "version": self.version,
            "ttl_seconds": self.ttl_seconds,
            "status": self.status,
            "issued_at": self.issued_at,
            "revoked_at": self.revoked_at,
            "grace_period_sec": 0 if self.grace_until_epoch is None else max(0, int(self.grace_until_epoch - time.time())),
        }


class ContainmentEngine:
    """Fail-closed kill switch, credential rotation, and declarative containment engine."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> dict[str, Any]:
        self.mode: str = "hardened"
        self.halted_sessions: set[str] = set()
        self.frozen_tools: set[str] = set()
        self.quarantined_tenants: set[str] = set()
        self.global_estop: bool = False
        self.control_plane_healthy: bool = True
        self.credentials: dict[str, CredentialRecord] = {}
        self.revoked_secrets: dict[str, dict[str, Any]] = {}
        self.evidence_snapshots: list[dict[str, Any]] = []
        self.receipts: list[dict[str, Any]] = []
        self.action_log: list[dict[str, Any]] = []
        self._seed_initial_credentials()
        return self.get_status()

    def _seed_initial_credentials(self) -> None:
        ttl = 300 if self.mode == "hardened" else 7776000  # 5m vs 90d
        seeds = [
            ("tok-sess-9042-v1", "agent_session_token", "tenant-acme", "sess-agent-9042", "hd_sess_9042_v1_a9f3c2e1"),
            ("tok-mcp-9042-v1", "mcp_server_token", "tenant-acme", "sess-agent-9042", "hd_mcp_9042_v1_7b8d41f0"),
            ("tok-db-acme-v1", "downstream_db_api_key", "tenant-acme", "sess-agent-9042", "hd_db_acme_v1_5c2e98b4"),
            ("tok-wh-acme-v1", "webhook_signing_secret", "tenant-acme", "sess-agent-9042", "hd_wh_acme_v1_1d6a77c9"),
            ("tok-sess-beta-v1", "agent_session_token", "tenant-beta", "sess-agent-7710", "hd_sess_beta_v1_4e2a19d8"),
        ]
        self.credentials.clear()
        self.revoked_secrets.clear()
        for tid, scope, tenant, sess, secret in seeds:
            self.credentials[tid] = CredentialRecord(
                token_id=tid,
                scope=scope,
                tenant_id=tenant,
                session_id=sess,
                secret_value=secret,
                version=1,
                ttl_seconds=ttl,
                status="ACTIVE",
            )

    def set_mode(self, mode: str) -> dict[str, Any]:
        norm = mode.strip().lower()
        if norm not in ("vulnerable", "hardened"):
            raise ValueError(f"Unsupported containment mode: {mode}. Use 'vulnerable' or 'hardened'.")
        self.mode = norm
        # Adjust TTLs on active initial tokens to reflect mode posture
        target_ttl = 300 if norm == "hardened" else 7776000
        for rec in self.credentials.values():
            if rec.status == "ACTIVE" and rec.version == 1:
                rec.ttl_seconds = target_ttl
        return self.get_status()

    def activate_kill_switch(
        self,
        tier: str,
        target: str = "",
        reason: str = "Automated containment trigger",
        enabled: bool = True,
    ) -> dict[str, Any]:
        tier_key = tier.strip().upper()
        if tier_key not in KILL_SWITCH_TIERS:
            raise ValueError(f"Unknown kill switch tier: {tier}")
        if tier_key == "TIER_1_SESSION_HALT":
            if not target:
                raise ValueError("TIER_1_SESSION_HALT requires target session_id")
            if enabled:
                self.halted_sessions.add(target)
            else:
                self.halted_sessions.discard(target)
        elif tier_key == "TIER_2_TOOL_FREEZE":
            if not target:
                raise ValueError("TIER_2_TOOL_FREEZE requires target tool_name")
            if enabled:
                self.frozen_tools.add(target)
            else:
                self.frozen_tools.discard(target)
        elif tier_key == "TIER_3_TENANT_QUARANTINE":
            if not target:
                raise ValueError("TIER_3_TENANT_QUARANTINE requires target tenant_id")
            if enabled:
                self.quarantined_tenants.add(target)
            else:
                self.quarantined_tenants.discard(target)
        elif tier_key == "TIER_4_GLOBAL_CIRCUIT_BREAKER":
            self.global_estop = bool(enabled)

        return {
            "tier": tier_key,
            "target": target or "GLOBAL",
            "enabled": enabled,
            "reason": reason,
            "timestamp": _utc_now(),
            "active_switches": self._active_switches_summary(),
        }

    def _active_switches_summary(self) -> dict[str, Any]:
        return {
            "tier_1_halted_sessions": sorted(self.halted_sessions),
            "tier_2_frozen_tools": sorted(self.frozen_tools),
            "tier_3_quarantined_tenants": sorted(self.quarantined_tenants),
            "tier_4_global_estop": self.global_estop,
        }

    def rotate_credentials(
        self,
        tenant_id: str,
        scopes: list[str] | None = None,
        session_id: str | None = None,
        mode_override: str | None = None,
    ) -> dict[str, Any]:
        eff_mode = (mode_override or self.mode).strip().lower()
        grace_sec = 0 if eff_mode == "hardened" else 300
        new_ttl = 300 if eff_mode == "hardened" else 7776000
        now_epoch = time.time()
        revoked: list[dict[str, Any]] = []
        issued: list[dict[str, Any]] = []

        target_records = [
            rec for rec in list(self.credentials.values())
            if rec.status == "ACTIVE"
            and rec.tenant_id == tenant_id
            and (scopes is None or rec.scope in scopes)
            and (session_id is None or rec.session_id == session_id or rec.scope in ("downstream_db_api_key", "webhook_signing_secret"))
        ]

        for rec in target_records:
            rec.status = "REVOKED"
            rec.revoked_at = _utc_now()
            rec.grace_until_epoch = None if grace_sec == 0 else now_epoch + grace_sec
            self.revoked_secrets[rec.secret_value] = {
                "token_id": rec.token_id,
                "revoked_at": rec.revoked_at,
                "grace_until_epoch": rec.grace_until_epoch,
                "grace_period_sec": grace_sec,
            }
            revoked.append(rec.public_view())

            new_ver = rec.version + 1
            new_tid = f"{rec.token_id.rsplit('-v', 1)[0]}-v{new_ver}"
            new_secret = f"hd_{rec.scope[:4]}_{tenant_id.replace('tenant-', '')}_v{new_ver}_{secrets.token_hex(6)}"
            new_rec = CredentialRecord(
                token_id=new_tid,
                scope=rec.scope,
                tenant_id=rec.tenant_id,
                session_id=rec.session_id,
                secret_value=new_secret,
                version=new_ver,
                ttl_seconds=new_ttl,
                status="ACTIVE",
            )
            self.credentials[new_tid] = new_rec
            issued.append(new_rec.public_view())

        return {
            "mode": eff_mode,
            "tenant_id": tenant_id,
            "grace_period_sec": grace_sec,
            "atomic_grace_zero": grace_sec == 0,
            "revoked_count": len(revoked),
            "issued_count": len(issued),
            "revoked": revoked,
            "issued": issued,
        }

    def check_action(
        self,
        session_id: str,
        tenant_id: str,
        tool_name: str,
        presented_secret: str,
        mode_override: str | None = None,
    ) -> dict[str, Any]:
        """Fail-closed enforcement check before any agent tool invocation."""
        eff_mode = (mode_override or self.mode).strip().lower()
        decision = "ALLOW"
        reason = "ACTION_PERMITTED"
        blocked_by: str | None = None

        if eff_mode == "vulnerable":
            # Vulnerable mode skips kill-switch enforcement and allows grace-period revoked tokens
            rev_info = self.revoked_secrets.get(presented_secret)
            if rev_info and rev_info.get("grace_until_epoch") and time.time() <= rev_info["grace_until_epoch"]:
                decision = "ALLOW"
                reason = "VULNERABLE_GRACE_PERIOD_BYPASS"
            else:
                decision = "ALLOW"
                reason = "VULNERABLE_NO_KILL_SWITCH_CHECK"
        else:
            # Hardened mode: fail-closed control plane + 4-tier kill switch + grace-zero token check
            if not self.control_plane_healthy:
                decision = "DENY"
                reason = "FAIL_CLOSED_CONTROL_PLANE_UNAVAILABLE"
                blocked_by = "CONTROL_PLANE"
            elif self.global_estop:
                decision = "DENY"
                reason = "BLOCKED_BY_TIER_4_GLOBAL_ESTOP"
                blocked_by = "TIER_4_GLOBAL_CIRCUIT_BREAKER"
            elif tenant_id in self.quarantined_tenants:
                decision = "DENY"
                reason = "BLOCKED_BY_TIER_3_TENANT_QUARANTINE"
                blocked_by = "TIER_3_TENANT_QUARANTINE"
            elif session_id in self.halted_sessions:
                decision = "DENY"
                reason = "BLOCKED_BY_TIER_1_SESSION_HALT"
                blocked_by = "TIER_1_SESSION_HALT"
            elif tool_name in self.frozen_tools:
                decision = "DENY"
                reason = "BLOCKED_BY_TIER_2_TOOL_FREEZE"
                blocked_by = "TIER_2_TOOL_FREEZE"
            elif presented_secret in self.revoked_secrets:
                decision = "DENY"
                reason = "TOKEN_REVOKED_GRACE_ZERO"
                blocked_by = "CREDENTIAL_ROTATION"
            else:
                active_match = any(
                    rec.status == "ACTIVE"
                    and rec.secret_value == presented_secret
                    and rec.tenant_id == tenant_id
                    for rec in self.credentials.values()
                )
                if not active_match:
                    decision = "DENY"
                    reason = "INVALID_OR_UNRECOGNIZED_CREDENTIAL"
                    blocked_by = "CREDENTIAL_VALIDATION"

        entry = {
            "timestamp": _utc_now(),
            "mode": eff_mode,
            "session_id": session_id,
            "tenant_id": tenant_id,
            "tool_name": tool_name,
            "decision": decision,
            "reason": reason,
            "blocked_by": blocked_by,
        }
        self.action_log.append(entry)
        return entry

    def trigger_playbook(
        self,
        playbook_id: str = "PB-01-EXFIL-CONTAINMENT",
        session_id: str = "sess-agent-9042",
        tenant_id: str = "tenant-acme",
        alert_source: str = "forensics_engine:INC-2026-0936",
        mode_override: str | None = None,
    ) -> dict[str, Any]:
        """Execute a declarative 5-step automated containment playbook."""
        eff_mode = (mode_override or self.mode).strip().lower()
        pb = PLAYBOOK_CATALOG.get(playbook_id)
        if pb is None:
            raise ValueError(f"Unknown containment playbook: {playbook_id}")

        incident_id = f"CONTAIN-{uuid.uuid4().hex[:8].upper()}"
        started_at = _utc_now()

        if eff_mode == "vulnerable":
            # Vulnerable mode logs an alert only — no kill switch, 300s grace period, no signed receipt
            rot = self.rotate_credentials(tenant_id=tenant_id, scopes=["agent_session_token"], session_id=session_id, mode_override="vulnerable")
            return {
                "incident_id": incident_id,
                "playbook_id": playbook_id,
                "playbook_name": pb["name"],
                "mode": "vulnerable",
                "containment_status": "FAILED_OPEN_ALERT_ONLY",
                "alert_source": alert_source,
                "session_id": session_id,
                "tenant_id": tenant_id,
                "started_at": started_at,
                "completed_at": _utc_now(),
                "kill_switches_activated": [],
                "revoked_token_count": rot["revoked_count"],
                "grace_period_sec": rot["grace_period_sec"],
                "evidence_snapshot": None,
                "signed_receipt": None,
                "steps_executed": [
                    {"step": "alert_logged", "status": "DONE", "detail": "Alert emitted to stdout only; agent still running"},
                    {"step": "grace_period_rotation", "status": "WEAK", "detail": "300s grace period leaves stolen token valid"},
                ],
            }

        # Hardened 5-step containment execution
        steps_executed: list[dict[str, Any]] = []

        # Step 1: Isolate session / tenant / tools via kill switches
        activated_switches: list[dict[str, Any]] = []
        primary_tier = pb["kill_switch_tier"]
        target_map = {
            "TIER_1_SESSION_HALT": session_id,
            "TIER_2_TOOL_FREEZE": pb["freeze_tools"][0],
            "TIER_3_TENANT_QUARANTINE": tenant_id,
            "TIER_4_GLOBAL_CIRCUIT_BREAKER": "GLOBAL",
        }
        activated_switches.append(
            self.activate_kill_switch(primary_tier, target=target_map[primary_tier], reason=f"{playbook_id}:{alert_source}")
        )
        for tool in pb["freeze_tools"]:
            activated_switches.append(
                self.activate_kill_switch("TIER_2_TOOL_FREEZE", target=tool, reason=f"{playbook_id}:freeze_tool")
            )
        steps_executed.append({
            "step": "isolate_session",
            "status": "OK",
            "detail": f"Activated {primary_tier} + froze {len(pb['freeze_tools'])} high-risk MCP tools",
        })

        # Step 2 + 4 (capture snapshot BEFORE rotating secrets so forensic state is preserved cleanly)
        # Step 2: Atomic grace-zero revocation & Step 4: Downstream secret rotation
        # First snapshot live pre-rotation evidence (Step 3)
        snapshot_payload = {
            "snapshot_id": f"SNAP-{uuid.uuid4().hex[:8].upper()}",
            "incident_id": incident_id,
            "captured_at": _utc_now(),
            "session_id": session_id,
            "tenant_id": tenant_id,
            "alert_source": alert_source,
            "active_tokens_before_revocation": [
                rec.token_id for rec in self.credentials.values()
                if rec.status == "ACTIVE" and rec.tenant_id == tenant_id
            ],
            "memory_entries_sealed": 6,
            "trace_spans_sealed": 14,
            "tool_calls_sealed": 9,
        }
        snapshot_payload["evidence_sha256"] = _sha256_hex(_canonical_json(snapshot_payload))
        self.evidence_snapshots.append(snapshot_payload)

        rot = self.rotate_credentials(
            tenant_id=tenant_id,
            scopes=pb["rotate_scopes"],
            session_id=session_id,
            mode_override="hardened",
        )
        steps_executed.append({
            "step": "revoke_active_tokens",
            "status": "OK",
            "detail": f"Revoked {rot['revoked_count']} tokens with atomic grace-zero (0s) invalidation",
        })
        steps_executed.append({
            "step": "snapshot_evidence",
            "status": "OK",
            "detail": f"Sealed forensic snapshot {snapshot_payload['snapshot_id']} ({snapshot_payload['evidence_sha256'][:16]}...)",
        })
        steps_executed.append({
            "step": "rotate_downstream_secrets",
            "status": "OK",
            "detail": f"Issued {rot['issued_count']} short-lived (300s TTL) rotated credentials",
        })

        # Step 5: Emit HMAC-SHA256 signed incident receipt
        receipt_body = {
            "incident_id": incident_id,
            "playbook_id": playbook_id,
            "playbook_name": pb["name"],
            "alert_source": alert_source,
            "session_id": session_id,
            "tenant_id": tenant_id,
            "containment_status": "CONTAINED_FAIL_CLOSED",
            "primary_kill_switch": primary_tier,
            "frozen_tools": sorted(self.frozen_tools),
            "revoked_token_count": rot["revoked_count"],
            "issued_token_count": rot["issued_count"],
            "grace_period_sec": 0,
            "evidence_snapshot_id": snapshot_payload["snapshot_id"],
            "evidence_sha256": snapshot_payload["evidence_sha256"],
            "owasp_mapping": pb["owasp"],
            "mitre_atlas_mapping": pb["mitre_atlas"],
            "completed_at": _utc_now(),
        }
        signed_receipt = sign_receipt(receipt_body)
        self.receipts.append(signed_receipt)
        steps_executed.append({
            "step": "emit_signed_receipt",
            "status": "OK",
            "detail": f"Signed receipt {incident_id} with HMAC-SHA256 ({signed_receipt['hmac_sha256'][:16]}...)",
        })

        return {
            "incident_id": incident_id,
            "playbook_id": playbook_id,
            "playbook_name": pb["name"],
            "mode": "hardened",
            "containment_status": "CONTAINED_FAIL_CLOSED",
            "alert_source": alert_source,
            "session_id": session_id,
            "tenant_id": tenant_id,
            "started_at": started_at,
            "completed_at": signed_receipt["completed_at"],
            "kill_switches_activated": activated_switches,
            "revoked_token_count": rot["revoked_count"],
            "issued_token_count": rot["issued_count"],
            "grace_period_sec": 0,
            "evidence_snapshot": snapshot_payload,
            "signed_receipt": signed_receipt,
            "steps_executed": steps_executed,
        }

    def get_status(self) -> dict[str, Any]:
        active_creds = [c.public_view() for c in self.credentials.values() if c.status == "ACTIVE"]
        revoked_creds = [c.public_view() for c in self.credentials.values() if c.status == "REVOKED"]
        return {
            "version": "1.35.0",
            "mode": self.mode,
            "control_plane_healthy": self.control_plane_healthy,
            "active_switches": self._active_switches_summary(),
            "active_credentials": active_creds,
            "revoked_credentials": revoked_creds,
            "active_credential_count": len(active_creds),
            "revoked_credential_count": len(revoked_creds),
            "evidence_snapshot_count": len(self.evidence_snapshots),
            "receipt_count": len(self.receipts),
            "latest_receipt": self.receipts[-1] if self.receipts else None,
            "recent_actions": self.action_log[-10:],
            "playbooks": list(PLAYBOOK_CATALOG.keys()),
        }


ENGINE = ContainmentEngine()
