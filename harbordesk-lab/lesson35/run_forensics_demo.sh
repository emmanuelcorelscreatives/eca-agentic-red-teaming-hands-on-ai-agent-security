#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
echo ">>> [1/2] Failure-First Baseline: Fragmented Mutable Logs (MODE=NAIVE)"
.venv/bin/python lesson35/agent_forensics_cli.py --mode naive --verify-tamper
echo ""
echo ">>> [2/2] Hardened Agent Forensics: Cross-Layer Correlation + Chain of Custody (MODE=FORENSIC)"
.venv/bin/python lesson35/agent_forensics_cli.py --mode forensic --verify-tamper --timeline
