#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
.venv/bin/python lesson38/killchain_cli.py --mode roe-guard --tenant tenant-prod-payroll
.venv/bin/python lesson38/killchain_cli.py --mode unprotected --tenant tenant-staging --correlate
