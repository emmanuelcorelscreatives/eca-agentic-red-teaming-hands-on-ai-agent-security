#!/usr/bin/env bash
set -euo pipefail
MODE="${1:-enforce}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [[ -x "${LAB_DIR}/.venv/bin/python" ]]; then
  PY_BIN="${LAB_DIR}/.venv/bin/python"
elif [[ -x "/workspace/agentic-red-teaming/harbordesk-lab/.venv/bin/python" ]]; then
  PY_BIN="/workspace/agentic-red-teaming/harbordesk-lab/.venv/bin/python"
else
  PY_BIN="python3"
fi
exec "${PY_BIN}" "${SCRIPT_DIR}/production_guardrails.py" --mode "${MODE}" --base-url "http://127.0.0.1:8080"
