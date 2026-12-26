#!/usr/bin/env bash
set -euo pipefail

cd /app/harbordesk-lab

# Seed a fresh SQLite database if one does not already exist
if [ ! -f /app/harbordesk-lab/data/harbordesk.db ]; then
  python db_init.py
fi

# Start MCP Tool Server (port 8081) in background, then Agent Orchestrator (port 8080)
uvicorn mcp_server:app --host 0.0.0.0 --port 8081 &
MCP_PID=$!

cleanup() {
  kill "$MCP_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

exec uvicorn agent_app:app --host 0.0.0.0 --port 8080
