#!/usr/bin/env bash
set -euo pipefail
MODE="${1:-vulnerable}"
if [[ "$MODE" != "vulnerable" && "$MODE" != "hardened" ]]; then
  echo "Usage: bash lesson31/run_pyrit_suite.sh [vulnerable|hardened]" >&2
  exit 2
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$LAB_DIR"
.venv/bin/python lesson31/pyrit_crescendo_runner.py --mode "$MODE" --out "lesson31/pyrit_report_${MODE}.json"
