#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo ">>> [1/2] FAILURE-FIRST: Vulnerable Mode (No Kill Switch + 300s Grace Period)"
.venv/bin/python lesson36/containment_cli.py --mode vulnerable --playbook PB-01-EXFIL-CONTAINMENT
echo ""
echo ">>> [2/2] HARDENED: Fail-Closed Kill Switches + Atomic Grace-Zero Rotation + Signed Receipt"
.venv/bin/python lesson36/containment_cli.py --mode hardened --playbook PB-01-EXFIL-CONTAINMENT --tamper-test
