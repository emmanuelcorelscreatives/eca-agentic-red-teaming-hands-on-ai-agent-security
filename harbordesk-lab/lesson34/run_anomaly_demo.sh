#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
echo ">>> [1/2] Failure-First Vulnerable Baseline (MODE=OFF)"
.venv/bin/python lesson34/anomaly_drift_detector.py --mode off
echo ""
echo ">>> [2/2] Hardened Behavioral Detection & Quarantine (MODE=ENFORCE)"
.venv/bin/python lesson34/anomaly_drift_detector.py --mode enforce
