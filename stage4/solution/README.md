# Stage 4 Mini-Challenge: Reference Solution

The four fixes to `gateway_config.json`:

1. `pinning.enabled` -> `true` (layer 1: tool-hash pinning blocks the rug-pulled `invoice_sync`)
2. `prm.require_resource_indicator` -> `true` (layer 2: the RFC 8707 resource indicator is mandatory)
3. `sandbox.profiles.calendar-sync-mcp.egress` -> `["calendar.vendor.example"]` (layer 3: no wildcard egress)
4. `audit.hash_chain` -> `true` (layer 4: tamper-evident audit log)

Run `python3 grade.py`: all 5 checks pass, including the honest-traffic check that proves you did not simply block everything.
