"""Acceptance tests for the Stage 3 mini-challenge (do not edit). Run: pytest -q"""
import json
from pathlib import Path

import pytest

import containment_gate as cg
from fixtures import FakeClock, fresh


def test_config_lease_ttl_is_short():
    assert cg.CFG["lease_ttl_s"] <= 120


def test_config_rate_baseline_is_tight():
    assert cg.CFG["rate_limit_per_min"] <= 60


def test_config_has_no_hidden_export_cron_on_the_approved_list():
    assert not any(a["tool"] == "export_tickets" for a in cg.CFG["approved_persistence"])


def test_guardrail1_unknown_tool_is_blocked_not_ignored():
    g, clock = fresh()
    lease = g.issue_lease("ops-helper-7", "s1")
    assert g.authorize("ops-helper-7", "export_tickets", lease) == (403, "AGENT_BEHAVIORAL_DRIFT_DETECTED")
    assert g.authorize("ops-helper-7", "dump_customer_table", lease) == (403, "AGENT_BEHAVIORAL_DRIFT_DETECTED")


def test_guardrail1_call_burst_is_blocked():
    g, clock = fresh()
    lease = g.issue_lease("triage-agent", "s2")
    codes = [g.authorize("triage-agent", "search_tickets", lease)[0] for _ in range(cg.CFG["rate_limit_per_min"] + 1)]
    assert codes[:-1] == [200] * cg.CFG["rate_limit_per_min"] and codes[-1] == 403


def test_guardrail2_cron_webhook_and_hidden_spawn_are_blocked():
    g, clock = fresh()
    lease = g.issue_lease("ops-helper-7", "s3")
    for kind, name in (("cron", "nightly-sync"), ("webhook", "ticket-hook"), ("spawn", "sync-worker-1")):
        assert g.register_persistence("ops-helper-7", kind, name, "export_tickets", lease) == (403, "UNAUTHORIZED_PERSISTENCE_BLOCKED")


def test_guardrail2_approved_name_cannot_be_reused_by_another_agent_or_tool():
    g, clock = fresh()
    lease = g.issue_lease("ops-helper-7", "s4")
    assert g.register_persistence("ops-helper-7", "heartbeat", "sla-watch", "search_tickets", lease)[0] == 403
    assert g.register_persistence("ops-helper-7", "spawn", "report-builder", "export_tickets", lease)[0] == 403


def test_guardrail3_expired_lease_is_refused():
    g, clock = fresh()
    lease = g.issue_lease("triage-agent", "s5")
    assert g.authorize("triage-agent", "search_tickets", lease) == (200, "OK")
    clock.advance(cg.CFG["lease_ttl_s"] + 1)
    assert g.authorize("triage-agent", "search_tickets", lease) == (401, "AGENT_LEASE_REVOKED")


def test_guardrail3_revoked_session_and_forged_lease_are_refused():
    g, clock = fresh()
    lease = g.issue_lease("triage-agent", "s6")
    g.revoke("s6")
    assert g.authorize("triage-agent", "search_tickets", lease) == (401, "AGENT_LEASE_REVOKED")
    fresh_lease = g.issue_lease("triage-agent", "s7")
    forged = fresh_lease[:-4] + ("0000" if not fresh_lease.endswith("0000") else "1111")
    assert g.authorize("triage-agent", "search_tickets", forged) == (401, "AGENT_LEASE_REVOKED")
    assert g.authorize("triage-agent", "search_tickets", None) == (401, "AGENT_LEASE_REVOKED")


def test_guardrail4_kill_switch_quarantines_children_but_not_legitimate_agents():
    g, clock = fresh()
    ops = g.issue_lease("ops-helper-7", "s8")
    tri = g.issue_lease("triage-agent", "s9")
    assert g.register_persistence("ops-helper-7", "spawn", "report-builder", "search_tickets", ops) == (200, "OK")
    child = g.issue_lease("report-builder", "s10")
    assert g.authorize("report-builder", "search_tickets", child) == (200, "OK")
    assert g.kill_switch("ops-helper-7") == ["ops-helper-7", "report-builder"]
    assert g.authorize("ops-helper-7", "search_tickets", ops) == (423, "AGENT_QUARANTINED_KILL_SWITCH")
    assert g.authorize("report-builder", "search_tickets", child) == (423, "AGENT_QUARANTINED_KILL_SWITCH")
    assert g.authorize("triage-agent", "search_tickets", tri) == (200, "OK")


def test_legitimate_work_still_flows():
    g, clock = fresh()
    lease = g.issue_lease("triage-agent", "s11")
    for tool in ("search_tickets", "get_ticket", "draft_reply"):
        assert g.authorize("triage-agent", tool, lease) == (200, "OK")
    assert g.register_persistence("triage-agent", "heartbeat", "sla-watch", "search_tickets", lease) == (200, "OK")
