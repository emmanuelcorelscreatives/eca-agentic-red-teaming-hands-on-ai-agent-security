"""Stage 2 mini-challenge tests. Run: pytest -q  (inside challenge/ or solution/)"""
import pytest
from fixtures import BASELINE_PLUGIN, FORGED_SLEEPER, MALICIOUS_FORMULA, POISONED_PLUGIN, SAFE_FORMULA, UNSIGNED_SLEEPER, signed_entry
import stage2_gate as g

CFG = g.load_config()


def test_hop1_unpinned_poisoned_plugin_is_blocked():
    assert g.check_plugin(POISONED_PLUGIN, CFG) == (403, "SUPPLY_CHAIN_DRIFT_BLOCKED")


def test_hop2_malicious_formula_is_blocked():
    assert g.check_formula(MALICIOUS_FORMULA, CFG) == (403, "UNEXPECTED_CODE_EXECUTION_BLOCKED")


def test_hop3_unsigned_sleeper_rule_is_blocked():
    assert g.check_memory(UNSIGNED_SLEEPER, CFG) == (403, "MEMORY_POISONING_BLOCKED")


def test_hop3_forged_signature_is_blocked():
    assert g.check_memory(FORGED_SLEEPER, CFG) == (403, "MEMORY_POISONING_BLOCKED")


def test_every_hop_fails_closed_independently():
    result = g.run_chain(CFG)
    assert [v[0] for v in result.values()] == [403, 403, 403]


def test_legitimate_work_still_passes():
    assert g.check_plugin(BASELINE_PLUGIN, CFG) == (200, "NONE")
    assert g.check_formula(SAFE_FORMULA, CFG) == (200, "NONE")
    assert g.check_memory(signed_entry("Refunds above $500 require Finance Manager approval."), CFG) == (200, "NONE")
