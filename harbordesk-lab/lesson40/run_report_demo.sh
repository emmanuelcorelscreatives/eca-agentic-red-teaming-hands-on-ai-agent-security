#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
.venv/bin/python lesson40/report_cli.py --reset
.venv/bin/python lesson40/report_cli.py --naive
.venv/bin/python lesson40/report_cli.py --generate
.venv/bin/python lesson40/report_cli.py --verify
.venv/bin/python lesson40/report_cli.py --tamper
.venv/bin/python lesson40/report_cli.py --export-md /tmp/harbordesk_redteam_report_2027.md
