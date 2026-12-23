# Solution notes (Stage 3 mini-challenge)

Four code fixes and three config fixes:

1. **Drift (guardrail 1):** replace the denylist with an allowlist: `if tool not in self._baseline(agent_id)` returns 403 AGENT_BEHAVIORAL_DRIFT_DETECTED. Unknown means deny. Tighten `rate_limit_per_min` to 30.
2. **Persistence (guardrail 2):** compare the whole registration (kind, name, agent_id, tool) with the approved list, and delete the hidden `nightly-sync` export cron from `approved_persistence`.
3. **Lease (guardrail 3):** the lease is valid only if the signature matches, the agent matches, the session is not revoked and it has not expired. Cut `lease_ttl_s` from 86400 to 60.
4. **Kill switch (guardrail 4):** quarantine the agent and every descendant, so a spawned child dies with its parent while legitimate agents keep running.

By Emmanuel Corels | Emmanuel Corels Academy
