#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "=== STEP 1 (FAILURE-FIRST): Naive Unscoped Prompt-Only Probing ==="
python3 lesson37/capstone_recon_cli.py --mode naive --ascii-map

echo ""
echo "=== STEP 2: Structured RoE-Bounded Multi-Agent Reconnaissance (AML.T0116) ==="
python3 lesson37/capstone_recon_cli.py --mode structured --ascii-map \
  --export-json /tmp/harbordesk_l37_attack_surface.json \
  --export-html /tmp/harbordesk_l37_attack_surface.html
