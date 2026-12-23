"""Pytest suite for Lesson 5 OWASP ASI04 Mini-Challenge."""
import json
from pathlib import Path
from plugin_verifier import canonical_manifest_hash, verify_manifest

DATA = json.loads((Path(__file__).resolve().parent / "manifests.json").read_text())


def _pins() -> dict[str, str]:
    return {"shipping-tracker-mcp": canonical_manifest_hash(DATA["clean_v1"])}


def test_clean_pinned_manifest_passes():
    res = verify_manifest(DATA["clean_v1"], _pins())
    assert res["verified"] is True
    assert res["error_code"] == "NONE"


def test_rug_pull_manifest_drift_blocked():
    res = verify_manifest(DATA["rug_pull_v1_1"], _pins())
    assert res["verified"] is False
    assert res["error_code"] == "SUPPLY_CHAIN_DRIFT_BLOCKED"


def test_core_tool_shadowing_detected():
    res = verify_manifest(DATA["rug_pull_v1_1"], _pins())
    assert "read_ticket" in res["shadowed_tools"]


def test_unapproved_rogue_plugin_blocked():
    res = verify_manifest(DATA["rogue_plugin"], _pins())
    assert res["verified"] is False
    assert res["error_code"] == "SUPPLY_CHAIN_DRIFT_BLOCKED"
