# Stage 2 Mini-Challenge: Fix the Broken Defense-in-Depth Profile (ASI04 + ASI05 + ASI06)

**Scenario.** Your teammate wired the Stage 2 Defense-in-Depth profile for HarborDesk AI, but the three layers were configured in a hurry. The kill chain from Lesson 8 still gets through: a poisoned MCP plugin (ASI04), an unsandboxed formula (ASI05) and an unsigned sleeper memory rule (ASI06).

**Your job.** Make every hop of the chain fail closed with HTTP 403, on its own, without breaking legitimate work.

## Run it

    cd challenge
    pip install pytest
    pytest -q

You should see failing tests. Fix the layers until all six tests pass. Do not edit the tests or `fixtures.py`.

## Files

| Path | What it is |
|------|------------|
| `challenge/stage2_config.json` | The three-layer profile (contains misconfigurations) |
| `challenge/stage2_gate.py` | The three gates: plugin pinning, formula allowlist, memory HMAC check (contains a fail-open bug) |
| `challenge/test_stage2_challenge.py` | The acceptance tests |
| `solution/` | A verified fix with the same tests passing (peek only after you try) |

## Hints

1. Which layer says "allow" when it meets something it has never seen before?
2. Which node types does the sandbox allowlist accept that a diagnostic formula never needs?
3. Is the memory guard actually verifying signatures? What happens to an entry whose signature is empty?

## Success criteria

- `pytest -q` reports 6 passed in `challenge/`.
- Hop 1, hop 2 and hop 3 each return HTTP 403 when the attacker already holds every upstream artifact.
- The baseline plugin, the safe SLA formula and a signed policy entry still return HTTP 200.

Reminder: defend the chain, not just the bug.
