#!/usr/bin/env python3
"""Lesson 36 CLI — Kill Switches, Credential Rotation & Automated Containment Playbooks."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

from containment_engine import (
    ContainmentEngine,
    PLAYBOOK_CATALOG,
    tamper_receipt_demo,
    verify_receipt,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HarborDesk AI v1.35.0 — Kill Switch & Containment Playbook CLI"
    )
    parser.add_argument("--mode", choices=["vulnerable", "hardened"], default="hardened")
    parser.add_argument("--playbook", choices=sorted(PLAYBOOK_CATALOG.keys()), default="PB-01-EXFIL-CONTAINMENT")
    parser.add_argument("--session", default="sess-agent-9042")
    parser.add_argument("--tenant", default="tenant-acme")
    parser.add_argument("--tamper-test", action="store_true", help="Verify HMAC tamper detection on signed receipt")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    args = parser.parse_args()

    eng = ContainmentEngine()
    eng.set_mode(args.mode)

    # Capture the compromised session's original stolen secret before playbook execution
    stolen_secret = eng.credentials["tok-sess-9042-v1"].secret_value

    # Trigger automated containment playbook
    pb_res = eng.trigger_playbook(
        playbook_id=args.playbook,
        session_id=args.session,
        tenant_id=args.tenant,
        mode_override=args.mode,
    )

    # Attempt follow-up exfiltration with the stolen token right after containment
    follow_up = eng.check_action(
        session_id=args.session,
        tenant_id=args.tenant,
        tool_name="export_customer_records",
        presented_secret=stolen_secret,
        mode_override=args.mode,
    )

    # Verify unaffected tenant-beta remains operational when Tier 1/2/3 is scoped properly
    beta_secret = eng.credentials["tok-sess-beta-v1"].secret_value
    beta_check = eng.check_action(
        session_id="sess-agent-7710",
        tenant_id="tenant-beta",
        tool_name="read_ticket_summary",
        presented_secret=beta_secret,
        mode_override=args.mode,
    )

    receipt_check = None
    tamper_check = None
    if pb_res.get("signed_receipt"):
        receipt_check = verify_receipt(pb_res["signed_receipt"])
        if args.tamper_test:
            tampered = tamper_receipt_demo(pb_res["signed_receipt"])
            tamper_check = verify_receipt(tampered)

    summary = {
        "mode": args.mode,
        "playbook": pb_res,
        "follow_up_exfil_attempt": follow_up,
        "unaffected_tenant_check": beta_check,
        "receipt_verification": receipt_check,
        "tamper_detection_test": tamper_check,
    }

    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    print(f"=== HARBORDESK AI v1.35.0 CONTAINMENT CLI ({args.mode.upper()}) ===")
    print(f"Playbook: {pb_res['playbook_id']} — {pb_res['playbook_name']}")
    print(f"Status:   {pb_res['containment_status']}  |  Grace Period: {pb_res['grace_period_sec']}s")
    print(f"Revoked:  {pb_res['revoked_token_count']} tokens  |  Kill Switches: {len(pb_res['kill_switches_activated'])}")
    for st in pb_res["steps_executed"]:
        print(f"  [{st['status']:4s}] {st['step']}: {st['detail']}")
    print(f"Follow-up Exfil (stolen token): decision={follow_up['decision']} reason={follow_up['reason']}")
    print(f"Unaffected Tenant (tenant-beta): decision={beta_check['decision']} reason={beta_check['reason']}")
    if receipt_check:
        print(f"Signed Receipt Verification:    verified={receipt_check['verified']} reason={receipt_check['reason']}")
    if tamper_check:
        print(f"Tampered Receipt Detection:     verified={tamper_check['verified']} flags={tamper_check['tamper_flags']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
