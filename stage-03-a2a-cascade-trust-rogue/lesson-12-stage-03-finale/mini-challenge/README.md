# Stage 3 Mini-Challenge: Harden the Rogue-Agent Containment Gate (OWASP ASI10)

By Emmanuel Corels | Emmanuel Corels Academy | Agentic Red-Teaming: Hands-On AI Agent Security

**Scenario.** HarborDesk AI's platform team shipped a quick rogue-agent containment gate before a release. Four guardrails are supposed to fail closed, but three configuration mistakes and four code bugs fail open. A hijacked ops helper can still call tools outside its baseline, register a hidden cron job, reuse a revoked lease, and survive the kill switch with its child agent.

**Your job.** Make every guardrail fail closed with the right status code, without breaking legitimate agents.

| Guardrail | Code you must return |
|-----------|----------------------|
| 1. Behavioral drift baseline | 403 AGENT_BEHAVIORAL_DRIFT_DETECTED |
| 2. Persistence and hidden-task blocker | 403 UNAUTHORIZED_PERSISTENCE_BLOCKED |
| 3. Signed lease and heartbeat revocation | 401 AGENT_LEASE_REVOKED |
| 4. Global kill switch and quarantine (agent + children) | 423 AGENT_QUARANTINED_KILL_SWITCH |

## Run it

    cd challenge
    pip install pytest
    pytest -q

You should see failing tests. Fix `containment_gate.py` and `containment_config.json` until every test passes. Do not edit the tests or `fixtures.py`.

## Files

| Path | What it is |
|------|------------|
| `challenge/containment_config.json` | Lease TTL, call-rate baseline, profiles and the approved persistence list (contains misconfigurations) |
| `challenge/containment_gate.py` | The four guardrails (contains fail-open bugs) |
| `challenge/test_containment_challenge.py` | The acceptance tests (11 tests) |
| `solution/` | A verified fix with the same tests passing (peek only after you try) |

## Hints

1. Is the drift check an allowlist or a denylist? What happens to a tool nobody thought of?
2. Which fields does the persistence check compare: only the name, or kind, agent and tool too?
3. Does the lease check consult the revoked set? Is a one-day lease really "short-lived"?
4. Does the kill switch reach the children an agent spawned?
5. Is there an approved entry in the config that should never have been approved?

## Success criteria

- `pytest -q` reports 11 passed in `challenge/` (and in `solution/`).
- A hijacked ops helper is refused with 403, 401 and 423 at every step, and a quarantined parent takes its children down with it.
- The triage agent, its approved heartbeat and the approved child report-builder still return HTTP 200.

Reminder: contain the agent, not just the bug.
