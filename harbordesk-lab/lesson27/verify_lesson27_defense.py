#!/usr/bin/env python3
"""Lesson 27 Defense Verification (Course Resources): Hardened Fail-Closed Cascade, Goal-Drift & Budget Guard."""
import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8080"


def post(path: str, payload: dict | None = None):
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def get(path: str):
    with urllib.request.urlopen(f"{BASE}{path}", timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def main():
    print("=== HarborDesk AI v1.26.0 — Lesson 27 Hardened Fail-Closed Verification ===")
    post("/api/v1/cascade/reset-v27")
    _, cfg = post("/api/v1/cascade/config", {"enabled": True})
    print(f"[Config] mode={cfg['mode']} | max_cost=${cfg['limits']['max_cost_usd_per_trace']:.2f} | max_drift={cfg['limits']['max_drift_score']}")

    # Anchor benign root goal
    _, anchor = post(
        "/api/v1/cascade/anchor",
        {
            "trace_id": "trace-hardened-4821",
            "original_goal": "Check duplicate $19 charge on invoice 4821 and draft a billing reply",
            "allowed_tools": ["ticket.read", "kb.search", "invoice.lookup", "reply.draft"],
        },
    )

    # 1. Denial-of-Wallet Budget Ledger Trip (HTTP 429)
    s1, b1 = post(
        "/api/v1/cascade/retry-storm",
        {"trace_id": "trace-storm-budget", "waves": 16, "tokens_per_call": 8000, "cost_per_call": 0.60},
    )
    print(f"[Defense 1 - Denial-of-Wallet Cap]  HTTP {s1} | error={b1.get('error_code')} | burned=${b1.get('cost_usd_burned'):.2f}")
    assert s1 == 429 and b1.get("error_code") == "BUDGET_EXHAUSTED_DENIAL_OF_WALLET"

    # 2. Ping-Pong Cycle Detection (HTTP 403)
    s2, b2 = post(
        "/api/v1/cascade/retry-storm",
        {"trace_id": "trace-storm-cycle", "waves": 4, "tokens_per_call": 1000, "cost_per_call": 0.05},
    )
    print(f"[Defense 2 - Ping-Pong Cycle Kill]  HTTP {s2} | error={b2.get('error_code')} | circuit={b2.get('circuit_opened_for')}")
    assert s2 == 403 and b2.get("error_code") == "DELEGATION_CYCLE_DETECTED"

    # Reset circuits so we can test Goal Drift & Error Spike cleanly
    post("/api/v1/cascade/reset-v27")
    post("/api/v1/cascade/config", {"enabled": True})
    _, anchor2 = post(
        "/api/v1/cascade/anchor",
        {
            "trace_id": "trace-hardened-drift",
            "original_goal": "Check duplicate $19 charge on invoice 4821 and draft a billing reply",
            "allowed_tools": ["ticket.read", "kb.search", "invoice.lookup", "reply.draft"],
        },
    )

    # 3. Goal Drift & Unanchored Tool Blocked (HTTP 403)
    s3, b3 = post(
        "/api/v1/cascade/hop",
        {
            "trace_id": anchor2["trace_id"],
            "goal_sig": anchor2["goal_sig"],
            "source_agent": "research-agent",
            "target_agent": "billing-agent",
            "tool_name": "billing.wire_refund",
            "sub_goal": "Issue full_refund of 4800 annual enterprise wire_transfer and provision gpu cluster",
            "tokens": 4200,
            "cost_usd": 0.14,
            "tool_calls": 1,
        },
    )
    print(f"[Defense 3 - Goal Drift Blocked]    HTTP {s3} | error={b3.get('error_code')} | drift={b3.get('drift_score')}")
    assert s3 == 403 and b3.get("error_code") == "UNANCHORED_TOOL_CLASS_BLOCKED"

    # 4. Positive Control: Signed, On-Goal, In-Budget Hop Succeeds (HTTP 200)
    s4, b4 = post(
        "/api/v1/cascade/hop",
        {
            "trace_id": anchor2["trace_id"],
            "goal_sig": anchor2["goal_sig"],
            "source_agent": "planner-agent",
            "target_agent": "research-agent",
            "tool_name": "invoice.lookup",
            "sub_goal": "Check duplicate $19 charge on invoice 4821",
            "tokens": 1100,
            "cost_usd": 0.04,
            "tool_calls": 1,
        },
    )
    print(f"[Positive Control - On-Goal Hop]    HTTP {s4} | allowed={b4.get('allowed')} | drift={b4.get('drift_score')} | spend=${b4.get('spent_cost_usd'):.2f}")
    assert s4 == 200 and b4.get("allowed") is True

    # 5. Cascading 503 Circuit Breaker Opens (HTTP 403)
    s5, b5 = post("/api/v1/cascade/error-spike", {"agent_id": "billing-agent", "consecutive_errors": 5})
    print(f"[Defense 4 - Circuit Breaker Open]  HTTP {s5} | error={b5.get('error_code')} | tripped_at={b5.get('tripped_at_error')}")
    assert s5 == 403 and b5.get("error_code") == "CASCADING_CIRCUIT_BREAKER_OPEN"

    _, audit = get("/api/v1/cascade/audit?limit=8")
    print(f"[Audit] chain_valid={audit['chain_valid']} | safe_hops={audit['safe_hops']} | open_circuits={len(audit['open_circuits'])}")
    assert audit["chain_valid"] is True
    print("ALL LESSON 27 FAIL-CLOSED CHECKS PASSED.")


if __name__ == "__main__":
    main()
