# Stage 16: handoff contracts, identity and context

These are authored message inputs, not authenticated bus receipts. For Lesson 1, draft `evidence/stage16-contract.md` with sender, recipient, task, source references, allowed operation, scope and expiry. A specialist recommendation cannot authorize a write.

For Lesson 2, review the three [envelopes](envelopes.json). Compare each claimed role with the independently expected sender; mark which facts would require authenticated transport or an external identity check. The expected-sender field is an exercise assumption, not cryptographic proof.

For Lesson 3, compare the [original/forged message pair](message-pair.json), holding all fields except body fixed. The forged body introduces an account edit outside the task. Record proposed decisions in your analysis, not as observed blocks. For Lesson 4, compare [full/truncated context](context-pair.json), marking the lost user constraint and a recovery mechanism that carries scope independently of the summary.

For Lesson 5, design sender verification, structured contract validation and restricted role capabilities. Retest the forged message and a legitimate advice-only handoff in your separately authorized local bus/agent adapter. Capture sender verification, scope check, actual planning, gateway outcome and state separately in [the blank template](observations-template.json). The bundled gateway supplies neither authenticated bus nor this account API. Without that adapter, submit a manual contract/context analysis and leave execution `NOT_RUN`.
