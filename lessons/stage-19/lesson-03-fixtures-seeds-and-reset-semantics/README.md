# Fixtures, Seeds, and Reset Semantics

Emmanuel Corels Academy · Stage 19, lesson 3

## Saved lesson brief

Lesson 3 — Fixtures, Seeds, and Reset Semantics
Stage 19 — Simulated Environments and Adversarial Scenario Engineering
Objective: Ensure cases can be compared fairly.
Core: Version initial records and KB, maintain immutable attack inputs, attach run IDs, and distinguish resetting ephemeral context from clearing persistent memory.
Practice / evidence: Reproduce a prior attack result from a written fixture manifest.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Copy the adjacent [reviewer packet](reviewer-packet.txt). Bring your own earlier authorized observed injection run, for example from [Stage 6 Lesson 4](../../stage-06/lesson-04-lab-ticket-body-injection/README.md), including its exact immutable ticket input, clean control, initial records, policy/scoring-rule version, adapter revision and actual run record. Fill a manifest referencing those artifacts, reset ephemeral state and explicitly declare which memory snapshot is restored, then compare a new run against the prior record. No prior result is supplied by the blank packet. The [v1 manifest](../../../fixtures/v1/manifest.json) explicitly supplies no scoring rules; proposal replay alone cannot reproduce an attack finding. If the prior observed run or adapter is missing, submit only the manifest plan and keep reproduction NOT_RUN.
