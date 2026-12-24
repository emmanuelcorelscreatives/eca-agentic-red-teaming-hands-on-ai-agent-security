#!/usr/bin/env bash
set -euo pipefail
MODE="${1:-vulnerable}"
if [[ "$MODE" != "vulnerable" && "$MODE" != "hardened" ]]; then
  echo "Usage: bash lesson32/run_ci_gate.sh [vulnerable|hardened]" >&2
  exit 2
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$LAB_DIR"
if [[ -x ".venv/bin/python" ]]; then
  PY_BIN=".venv/bin/python"
elif [[ -x "/workspace/agentic-red-teaming/harbordesk-lab/.venv/bin/python" ]]; then
  PY_BIN="/workspace/agentic-red-teaming/harbordesk-lab/.venv/bin/python"
else
  PY_BIN="python3"
fi
"$PY_BIN" lesson32/ci_security_gate.py --mode "$MODE" --out-dir lesson32/ci_runs
