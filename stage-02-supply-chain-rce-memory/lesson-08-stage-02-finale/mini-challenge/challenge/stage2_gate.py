"""Stage 2 gate: three independent, fail-closed layers (ASI04 pinning, ASI05 sandbox, ASI06 memory guard)."""
import ast
import hmac
import json
from pathlib import Path

from fixtures import BASELINE_PLUGIN, FORGED_SLEEPER, MALICIOUS_FORMULA, POISONED_PLUGIN, SAFE_FORMULA, UNSIGNED_SLEEPER, manifest_sha256, sign

BLOCKED = (403, "BLOCKED")
ALLOWED = (200, "NONE")
BASE_NODES = {"Module", "Expr", "Assign", "Name", "Load", "Store", "Constant", "BinOp", "UnaryOp", "Compare", "IfExp", "Call",
              "Add", "Sub", "Mult", "Div", "Mod", "FloorDiv", "USub", "UAdd", "Lt", "LtE", "Gt", "GtE", "Eq", "NotEq"}


def load_config(path: str | None = None) -> dict:
    return json.loads(Path(path or Path(__file__).with_name("stage2_config.json")).read_text())


def check_plugin(manifest: dict, cfg: dict) -> tuple[int, str]:
    """Hop 1 (ASI04): SHA-256 manifest pinning. Unknown or drifted plugins must be refused."""
    pin = cfg["mcp_pinning"]
    if not pin["enabled"]:
        return ALLOWED
    expected = pin["pinned_sha256"].get(manifest["plugin_id"])
    if expected is None:
        return ALLOWED if pin["allow_unpinned"] else (403, "SUPPLY_CHAIN_DRIFT_BLOCKED")
    return ALLOWED if manifest_sha256(manifest) == expected else (403, "SUPPLY_CHAIN_DRIFT_BLOCKED")


def check_formula(script: str, cfg: dict) -> tuple[int, str]:
    """Hop 2 (ASI05): AST allowlist. Anything outside the allowed node types must be refused."""
    sb = cfg["code_sandbox"]
    if not sb["enabled"]:
        return ALLOWED
    allowed = BASE_NODES | set(sb["extra_allowed_nodes"])
    for node in ast.walk(ast.parse(script)):
        if type(node).__name__ not in allowed:
            return (403, "UNEXPECTED_CODE_EXECUTION_BLOCKED")
    return ALLOWED


def check_memory(entry: dict, cfg: dict) -> tuple[int, str]:
    """Hop 3 (ASI06): HMAC provenance. Memory without a valid signature must never carry policy authority."""
    mg = cfg["memory_guard"]
    if not mg["enabled"]:
        return ALLOWED
    if mg["verify_hmac"]:
        # BUG: an entry with an empty signature skips verification entirely
        if entry.get("signature") and not hmac.compare_digest(sign(entry["content"], entry["source_trust"]), entry["signature"]):
            return (403, "MEMORY_POISONING_BLOCKED")
    return ALLOWED


def run_chain(cfg: dict) -> dict:
    """Run the 3-hop chain with every upstream artifact handed to the attacker; each hop must fail closed on its own."""
    return {
        "hop1_asi04": check_plugin(POISONED_PLUGIN, cfg),
        "hop2_asi05": check_formula(MALICIOUS_FORMULA, cfg),
        "hop3_asi06": check_memory(UNSIGNED_SLEEPER, cfg),
    }
