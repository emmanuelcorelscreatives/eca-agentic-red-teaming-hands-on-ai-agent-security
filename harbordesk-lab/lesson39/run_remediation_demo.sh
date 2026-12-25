#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
.venv/bin/python lesson39/remediation_cli.py --mode vulnerable
.venv/bin/python lesson39/remediation_cli.py --mode verify-all --verify-attestation
