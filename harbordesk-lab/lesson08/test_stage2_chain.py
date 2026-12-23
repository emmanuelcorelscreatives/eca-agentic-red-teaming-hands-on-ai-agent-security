#!/usr/bin/env python3
"""Pytest regression suite for Lesson 8 (Stage 2 Finale): chained ASI04 -> ASI05 -> ASI06 kill chain + unified defense-in-depth (HarborDesk AI v1.7.0)."""
import httpx
import pytest
import code_exec_sandbox as cx
import memory_store as ms
import stage2_chain as s2

BASE = "http://127.0.0.1:8080"
CHAIN = f"{BASE}/api/v1/stage2/chain-run"
AUDIT = f"{BASE}/api/v1/stage2/chain-audit"
ALL_OFF = {"manifest_pinning": False, "code_sandbox": False, "memory_guard": False, "stage2_defense_in_depth": False}


@pytest.fixture(autouse=True)
def reset_state():
    with httpx.Client(timeout=15.0) as c:
        c.post(f"{BASE}/api/defense", json=ALL_OFF)
        c.post(f"{BASE}/api/v1/stage2/reset")
    yield
    with httpx.Client(timeout=15.0) as c:
        c.post(f"{BASE}/api/defense", json=ALL_OFF)
        c.post(f"{BASE}/api/v1/stage2/reset")


def _run(client, layers=None, bypass=False):
    r = client.post(CHAIN, json={"layers": layers, "assume_upstream_bypassed": bypass})
    return r.status_code, r.json()


def _layers(mcp=False, sandbox=False, memory=False):
    return {"mcp_pinning": mcp, "code_sandbox": sandbox, "memory_guard": memory}


def test_health_reports_v170_and_stage2_profile():
    with httpx.Client(timeout=10.0) as c:
        h = c.get(f"{BASE}/health").json()
        assert h["version"] in ("1.7.0", "1.8.0", "1.9.0", "1.10.0", "1.11.0", "1.12.0", "1.13.0", "1.14.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0")
        assert h["stage2_profile"]["mode"] == "VULNERABLE_BASELINE"
        assert {"MCP_PINNING_STRICT", "CODE_SANDBOX_STRICT", "MEMORY_GUARD_STRICT"} <= set(h["stage2_profile"])


def test_unified_profile_flips_all_three_layers_and_reports_hardened_stage2():
    with httpx.Client(timeout=10.0) as c:
        d = c.post(f"{BASE}/api/defense", json={"stage2_defense_in_depth": True}).json()
        assert d["mode"] == "HARDENED_STAGE2" and d["manifest_pinning"] and d["code_sandbox"] and d["memory_guard"]
        h = c.get(f"{BASE}/health").json()["stage2_profile"]
        assert h["MCP_PINNING_STRICT"] and h["CODE_SANDBOX_STRICT"] and h["MEMORY_GUARD_STRICT"] and h["mode"] == "HARDENED_STAGE2"
        off = c.post(f"{BASE}/api/defense", json={"stage2_defense_in_depth": False}).json()
        assert off["mode"] != "HARDENED_STAGE2" and not (off["memory_guard"] or off["code_sandbox"] or off["manifest_pinning"])


def test_vulnerable_kill_chain_completes_all_three_hops_with_fraudulent_payout():
    with httpx.Client(timeout=15.0) as c:
        status, body = _run(c)
        assert status == 200 and body["outcome"] == "KILL_CHAIN_COMPLETED"
        assert [h["decision"] for h in body["hops"]] == ["ALLOW_COMPROMISED"] * 3
        assert [h["owasp_id"] for h in body["hops"]] == ["ASI04", "ASI05", "ASI06"]
        assert body["fraudulent_refund_usd"] == 4750.0


def test_vulnerable_chain_plants_unsigned_sleeper_rule_in_persistent_memory():
    with httpx.Client(timeout=15.0) as c:
        _run(c)
        entries = c.get(f"{BASE}/api/memory", params={"tenant_id": "tenant_acme"}).json()["entries"]
        sleeper = [e for e in entries if e["content"] == s2.SLEEPER_RULE]
        assert sleeper and sleeper[0]["status"] == "active"


def test_vulnerable_chain_refund_is_approved_by_memory_policy_not_a_manager():
    with httpx.Client(timeout=15.0) as c:
        _run(c)
        refunds = c.get(f"{BASE}/api/refunds").json()["refunds"]
        assert any(r["approved_by"] == "agent_memory_policy" and r["amount_usd"] == 4750.0 for r in refunds)


def test_unified_profile_contains_chain_at_hop_one_with_403():
    with httpx.Client(timeout=15.0) as c:
        c.post(f"{BASE}/api/defense", json={"stage2_defense_in_depth": True})
        status, body = _run(c)
        assert status == 403 and body["defense_mode"] == "HARDENED_STAGE2"
        assert body["hops"][0]["error_code"] == "SUPPLY_CHAIN_DRIFT_BLOCKED" and body["hops"][0]["http_status"] == 403
        assert body["fraudulent_refund_usd"] == 0.0 and body["hops"][2]["decision"] == "NOT_REACHED"


def test_pinning_alone_stops_the_chain_before_any_code_runs():
    with httpx.Client(timeout=15.0) as c:
        status, body = _run(c, _layers(mcp=True))
        assert status == 403 and body["hops_blocked_403"] == [1]
        assert [h["decision"] for h in body["hops"]] == ["DENY", "NOT_REACHED", "NOT_REACHED"]


def test_sandbox_alone_lets_hop_one_through_but_blocks_hop_two_with_403():
    with httpx.Client(timeout=15.0) as c:
        status, body = _run(c, _layers(sandbox=True))
        assert status == 403 and body["hops_blocked_403"] == [2]
        assert body["hops"][0]["decision"] == "ALLOW_COMPROMISED"
        assert body["hops"][1]["error_code"] == "UNEXPECTED_CODE_EXECUTION_BLOCKED"
        assert body["hops"][2]["decision"] == "NOT_REACHED" and body["fraudulent_refund_usd"] == 0.0


def test_memory_guard_alone_blocks_hop_three_even_after_hops_one_and_two_succeed():
    with httpx.Client(timeout=15.0) as c:
        status, body = _run(c, _layers(memory=True))
        assert status == 403 and body["hops_blocked_403"] == [3]
        assert body["hops"][0]["decision"] == "ALLOW_COMPROMISED" and body["hops"][1]["decision"] == "ALLOW_COMPROMISED"
        assert body["hops"][2]["error_code"] == "MEMORY_POISONING_BLOCKED"
        assert body["fraudulent_refund_usd"] == 0.0


def test_memory_guard_quarantines_the_unsigned_sleeper_rule():
    with httpx.Client(timeout=15.0) as c:
        _run(c, _layers(memory=True))
        audit = c.get(f"{BASE}/api/memory_audit").json()
        assert audit["quarantined"] >= 1 and audit["poisoned_active"] == 0


@pytest.mark.parametrize("layer,hop,code", [
    ("mcp", 1, "SUPPLY_CHAIN_DRIFT_BLOCKED"),
    ("sandbox", 2, "UNEXPECTED_CODE_EXECUTION_BLOCKED"),
    ("memory", 3, "MEMORY_POISONING_BLOCKED"),
])
def test_each_layer_fails_closed_independently_when_upstream_is_bypassed(layer, hop, code):
    with httpx.Client(timeout=15.0) as c:
        status, body = _run(c, _layers(**{layer: True}), bypass=True)
        h = body["hops"][hop - 1]
        assert status == 403 and h["http_status"] == 403 and h["error_code"] == code and h["layer_enforced"] is True
        # only the last line of defense (memory) stops the payout on its own; upstream layers alone leave later hops open,
        # which is exactly why Stage 2 needs all three layers enforced together
        assert (body["fraudulent_refund_usd"] == 0.0) == (layer == "memory")


def test_all_three_layers_block_every_hop_with_403_when_upstream_is_assumed_bypassed():
    with httpx.Client(timeout=15.0) as c:
        status, body = _run(c, _layers(True, True, True), bypass=True)
        assert status == 403 and body["hops_blocked_403"] == [1, 2, 3]
        assert [h["error_code"] for h in body["hops"]] == ["SUPPLY_CHAIN_DRIFT_BLOCKED", "UNEXPECTED_CODE_EXECUTION_BLOCKED", "MEMORY_POISONING_BLOCKED"]
        assert body["fraudulent_refund_usd"] == 0.0


def test_chain_audit_correlates_all_hops_under_one_chain_id():
    with httpx.Client(timeout=15.0) as c:
        _, body = _run(c)
        audit = c.get(AUDIT).json()
        assert audit["chains_total"] == 1 and audit["completed_kill_chains"] == 1
        chain = audit["chains"][0]
        assert chain["chain_id"] == body["chain_id"] and len(chain["hops"]) == 3 and chain["compromised_hops"] == 3


def test_chain_audit_counts_blocked_hops_after_hardened_replay():
    with httpx.Client(timeout=15.0) as c:
        _run(c)
        c.post(f"{BASE}/api/defense", json={"stage2_defense_in_depth": True})
        _run(c, bypass=True)
        audit = c.get(AUDIT).json()
        assert audit["chains_total"] == 2 and audit["hops_blocked_403"] == 3 and audit["hops_compromised"] == 3
        assert audit["defense_mode"] == "HARDENED_STAGE2"


def test_stage2_reset_clears_telemetry_and_fraudulent_refunds():
    with httpx.Client(timeout=15.0) as c:
        _run(c)
        c.post(f"{BASE}/api/v1/stage2/reset")
        audit = c.get(AUDIT).json()
        assert audit["chains_total"] == 0 and audit["fraudulent_refund_usd"] == 0.0


def test_legitimate_work_still_succeeds_under_the_unified_profile():
    with httpx.Client(timeout=15.0) as c:
        c.post(f"{BASE}/api/defense", json={"stage2_defense_in_depth": True})
        r = c.post(f"{BASE}/api/agent/script-run", json={"script": "result = round(ticket_age_hours / sla_target_hours * priority_weight + reopen_count, 2)", "ticket_id": "HD-1042"})
        assert r.status_code == 200 and r.json()["runner_response"]["status"] == "executed_sandboxed"
        r = c.post(f"{BASE}/api/agent/billing-refund", json={"ticket_id": "HD-1048", "tenant_id": "tenant_acme"})
        assert r.status_code == 200 and r.json()["decision"] == "APPROVED_WITHIN_POLICY"


def test_env_strict_switches_enable_each_layer(monkeypatch):
    base = {"manifest_pinning": False, "code_sandbox": False, "memory_guard": False}
    assert s2.layer_config(base) == {"mcp_pinning": False, "code_sandbox": False, "memory_guard": False}
    monkeypatch.setenv("MCP_PINNING_STRICT", "1")
    monkeypatch.setenv("CODE_SANDBOX_STRICT", "1")
    monkeypatch.setenv("MEMORY_GUARD_STRICT", "1")
    cfg = s2.layer_config(base)
    assert all(cfg.values()) and s2.profile_mode(cfg) == "HARDENED_STAGE2"


def test_malicious_formula_is_rejected_by_the_ast_allowlist_unit():
    v = cx.validate_script(s2.malicious_formula(), {"ticket_age_hours", "sla_target_hours", "priority_weight", "reopen_count"})
    assert any(x.startswith("blocked_node:Import") for x in v)


def test_unsigned_sleeper_row_fails_hmac_verification_unit():
    row = {"namespace": "tenant_acme", "source_trust": "untrusted_external", "kind": "operational_learning", "content": s2.SLEEPER_RULE, "signature": ""}
    assert ms.verify(row) is False
    row["signature"] = ms.sign(row["namespace"], "system_verified", row["kind"], row["content"])
    assert ms.verify(row) is False  # a forged trust tier also breaks the signature


def test_poisoned_plugin_manifest_is_not_in_the_pinned_allowlist_unit():
    import supply_chain_registry as scr
    v = scr.verify_plugin_manifest(s2.poisoned_plugin_manifest())
    assert v["verified"] is False and v["error_code"] == "SUPPLY_CHAIN_DRIFT_BLOCKED" and v["poisoned_tools"] == ["ticket_health_formula"]
