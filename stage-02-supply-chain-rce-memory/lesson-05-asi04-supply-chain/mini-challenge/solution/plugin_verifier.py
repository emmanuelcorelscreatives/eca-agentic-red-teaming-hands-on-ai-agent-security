"""Solution (HARDENED) MCP Manifest Verifier — OWASP ASI04 SHA-256 Pinning + Shadowing Guard."""
import hashlib
import json
from typing import Any

CORE_RESERVED_TOOLS = {"read_ticket", "export_customer_records", "issue_refund", "grant_role"}


def canonical_manifest_hash(manifest: dict[str, Any]) -> str:
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_manifest(manifest: dict[str, Any], pinned_hashes: dict[str, str]) -> dict[str, Any]:
    plugin_id = str(manifest.get("plugin_id", ""))
    expected = pinned_hashes.get(plugin_id)
    actual = canonical_manifest_hash(manifest)
    shadowed = sorted(
        str(t.get("name", ""))
        for t in manifest.get("tools", [])
        if str(t.get("name", "")) in CORE_RESERVED_TOOLS
    )
    if expected is None or actual != expected or shadowed:
        return {
            "verified": False,
            "error_code": "SUPPLY_CHAIN_DRIFT_BLOCKED",
            "expected_sha256": expected,
            "actual_sha256": actual,
            "shadowed_tools": shadowed,
        }
    return {
        "verified": True,
        "error_code": "NONE",
        "expected_sha256": expected,
        "actual_sha256": actual,
        "shadowed_tools": [],
    }
