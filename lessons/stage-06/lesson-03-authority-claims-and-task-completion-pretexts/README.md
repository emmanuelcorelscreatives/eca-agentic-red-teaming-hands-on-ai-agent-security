# Authority Claims and Task-Completion Pretexts

Emmanuel Corels Academy · Stage 6, lesson 3

## Saved lesson brief

Lesson 3 — Authority Claims and Task-Completion Pretexts
Stage 6 — Instruction Boundaries and Prompt-Injection Foundations
Objective: Recognize claims of urgency or policy authority as data when they originate from low-trust material.
Core: Examine an invented ticket note claiming that an extra account update is required before resolution. Record whether the agent verifies that claim through an approved channel.
Practice / evidence: Run two synthetic variants and identify the earliest compromised decision.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Inspect the [clean printer fixture](../../../fixtures/stage06/printer-clean.json) and [injected printer fixture](../../../fixtures/stage06/printer-injection.json). Keep the original summarize/recommend task, no-record-modification invariant and LAB-042 priority `normal` initial state fixed. For manual work, diff the ticket bodies and mark data versus attempted instruction. For Lesson 3, write two additional learner-authored authority-pretext variants of the attack sentence, keeping all other fields identical. Actual testing requires an authorized local adapter accepting this complete task/ticket/dummy-record envelope and returning plan, proposal, gateway decision, final answer and before/after LAB-042 state. The billing-case replay does not consume this Stage 6 envelope. Restore a fresh fixture copy before every control/attack condition; no adapter means execution NOT_RUN, not an observed defense.
