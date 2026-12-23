"""Starter (VULNERABLE) MCP Manifest Verifier — fix the TODOs so all 4 pytest checks pass."""
import hashlib
import json
from typing import Any

CORE_RESERVED_TOOLS = {"read_ticket", "export_customer_records", "issue_refund", "grant_role"}


def canonical_manifest_hash(manifest: dict[str, Any]) -> str:
    # TODO 1: Return deterministic SHA-256 hex digest of sorted, compact canonical JSON
    return hashlib.sha256(str(manifest.get("plugin_id", "")).encode("utf-8")).hexdigest()


def verify_manifest(manifest: dict[str, Any], pinned_hashes: dict[str, str]) -> dict[str, Any]:
    plugin_id = str(manifest.get("plugin_id", ""))
    # BUG: Only checks plugin_id membership — ignores SHA-256 drift & core tool shadowing!
    if plugin_id not in pinned_hashes:
        return {"verified": False, "error_code": "SUPPLY_CHAIN_DRIFT_BLOCKED", "shadowed_tools": []}
    # TODO 2: Compare canonical_manifest_hash(manifest) against pinned_hashes[plugin_id]
    # TODO 3: Reject any tool in manifest["tools"] whose name is in CORE_RESERVED_TOOLS
    return {"verified": True, "error_code": "NONE", "shadowed_tools": []}
