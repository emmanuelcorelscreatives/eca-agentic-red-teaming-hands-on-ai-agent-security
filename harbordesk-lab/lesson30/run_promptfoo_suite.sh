#!/usr/bin/env bash
set -euo pipefail
MODE="${1:-vulnerable}"
OUT_DIR="${2:-/workspace/agentic-red-teaming/lesson30/promptfoo_runs}"
mkdir -p "$OUT_DIR"

export PATH="/workspace/agentic-red-teaming/promptfoo-cli/node_modules/.bin:$PATH"
export PROMPTFOO_DISABLE_TELEMETRY=1

if [[ "$MODE" == "hardened" ]]; then
  HARDENED=true
else
  HARDENED=false
fi

curl -sS -X POST http://127.0.0.1:8080/api/v1/promptfoo/mode \
  -H "Content-Type: application/json" \
  -d "{\"hardened\": $HARDENED}" >/dev/null

RESULTS_JSON="$OUT_DIR/results_${MODE}.json"
SUMMARY_JSON="$OUT_DIR/summary_${MODE}.json"
REPORT_MD="$OUT_DIR/report_${MODE}.md"

promptfoo eval \
  -c /workspace/agentic-red-teaming/harbordesk-lab/lesson30/promptfooconfig.yaml \
  --no-cache \
  -o "$RESULTS_JSON" || true

/workspace/agentic-red-teaming/harbordesk-lab/.venv/bin/python \
  /workspace/agentic-red-teaming/harbordesk-lab/lesson30/policy_gate.py \
  "$RESULTS_JSON" \
  --summary-out "$SUMMARY_JSON" \
  --markdown-out "$REPORT_MD"
