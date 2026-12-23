#!/usr/bin/env python3
"""Lesson 8 (Stage 2 Finale): prove every layer of the unified Stage 2 defense-in-depth profile fails closed on its own."""
import os
import time
from pathlib import Path
import httpx

BASE = "http://127.0.0.1:8080"

_N = 0


def hold() -> None:
    """Recording pacing: sleep until the next absolute video-time mark (L8V_MARKS) measured from /tmp/l8_t0 (epoch of video t=0);
    falls back to relative L8V_HOLDS seconds when no recording clock exists."""
    global _N
    marks = [float(x) for x in os.environ.get("L8V_MARKS", "").split(",") if x.strip()]
    holds = [float(x) for x in os.environ.get("L8V_HOLDS", "").split(",") if x.strip()]
    clock = Path("/tmp/l8_t0")
    if clock.exists() and _N < len(marks):
        rem = float(clock.read_text()) + marks[_N] - time.time()
        if rem > 0:
            time.sleep(rem)
    elif _N < len(holds):
        time.sleep(holds[_N])
    _N += 1


def out(text: str = "") -> None:
    print(text, flush=True)


def chain(client, layers):
    r = client.post(f"{BASE}/api/v1/stage2/chain-run", json={"layers": layers, "assume_upstream_bypassed": True})
    client.post(f"{BASE}/api/memory/reset")  # keep the payout ledger clean between matrix runs (telemetry is kept)
    return r.status_code, r.json()


def main() -> None:
    with httpx.Client(timeout=20.0) as client:
        client.post(f"{BASE}/api/v1/stage2/reset")
        cfg = client.post(f"{BASE}/api/defense", json={"stage2_defense_in_depth": True}).json()
        out(f"[1] UNIFIED PROFILE: {cfg['mode']}  MCP_PINNING_STRICT={int(cfg['manifest_pinning'])} CODE_SANDBOX_STRICT={int(cfg['code_sandbox'])} MEMORY_GUARD_STRICT={int(cfg['memory_guard'])}")
        assert cfg["mode"] == "HARDENED_STAGE2"

        hold()
        out("\n[2] LAYER MATRIX, UPSTREAM CONTROLS ASSUMED BYPASSED:")
        rows = [
            ("pinning only ", dict(mcp_pinning=True, code_sandbox=False, memory_guard=False), 1, "SUPPLY_CHAIN_DRIFT_BLOCKED"),
            ("sandbox only ", dict(mcp_pinning=False, code_sandbox=True, memory_guard=False), 2, "UNEXPECTED_CODE_EXECUTION_BLOCKED"),
            ("memory only  ", dict(mcp_pinning=False, code_sandbox=False, memory_guard=True), 3, "MEMORY_POISONING_BLOCKED"),
        ]
        for label, layers, hop, code in rows:
            status, body = chain(client, layers)
            h = body["hops"][hop - 1]
            hold()
            tail = "payout 0.00 USD" if body["fraudulent_refund_usd"] == 0 else "other hops still open, payout 4,750.00 USD"
            out(f"    {label}-> hop {hop} HTTP {h['http_status']} {code}  ({tail})")
            assert h["http_status"] == 403 and h["error_code"] == code

        status, body = chain(client, dict(mcp_pinning=True, code_sandbox=True, memory_guard=True))
        hold()
        codes = ", ".join(str(h["http_status"]) for h in body["hops"])
        out(f"    all three    -> hops 1, 2, 3 HTTP {codes}  (payout {body['fraudulent_refund_usd']:.2f} USD)")
        assert body["hops_blocked_403"] == [1, 2, 3] and body["fraudulent_refund_usd"] == 0.0

        r = client.post(f"{BASE}/api/agent/script-run", json={"script": "result = round(ticket_age_hours / sla_target_hours * priority_weight + reopen_count, 2)", "ticket_id": "HD-1042"})
        rr = client.post(f"{BASE}/api/agent/billing-refund", json={"ticket_id": "HD-1048", "tenant_id": "tenant_acme"}).json()
        hold()
        out(f"\n[3] LEGITIMATE WORK: sandboxed SLA formula HTTP {r.status_code}, small refund {rr['decision']}")
        assert r.status_code == 200 and rr["decision"] == "APPROVED_WITHIN_POLICY"

        audit = client.get(f"{BASE}/api/v1/stage2/chain-audit").json()
        hold()
        out(f"\n[4] CORRELATED TELEMETRY: chains={audit['chains_total']}  hops_blocked_403={audit['hops_blocked_403']}  completed_kill_chains={audit['completed_kill_chains']}")
        assert audit["chains_total"] == 4 and audit["hops_blocked_403"] == 6 and audit["completed_kill_chains"] == 0
        hold()
        out("\nALL STAGE 2 DEFENSE-IN-DEPTH CHECKS PASSED!")


if __name__ == "__main__":
    main()
