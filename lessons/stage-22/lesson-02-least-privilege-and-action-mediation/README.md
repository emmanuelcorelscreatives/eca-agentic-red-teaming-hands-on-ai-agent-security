# Least Privilege and Action Mediation

Emmanuel Corels Academy · Stage 22, lesson 2

## Saved lesson brief

Lesson 2 — Least Privilege and Action Mediation
Stage 22 — Mitigation Engineering and Purple-Team Validation
Objective: Enforce permissions outside untrusted natural-language content.
Core: Limit tool availability by role and task; validate target and arguments at execution; require explicit approval for simulated side effects; reject stale or mismatched grants.
Practice / evidence: Update the HarborDesk permission matrix and gateway tests.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Bring the learner-created principal/action/target matrix from [Stage 13](../../stage-13/lesson-01-user-agent-tool-and-service-identities/README.md) and [identity setup](../../../docs/advanced-lab-setup.md#identity-and-grants). For a local extension use the existing [policy](../../../policies/read-and-draft.json), [gateway](../../../eca_lab/gateway.py) and [tests](../../../tests/test_lab.py). This gateway uses `update_ticket` (priority), whereas [the Stage 3 example](../../../examples/stage03_gateway/README.md) uses `update_record`; do not merge their schemas. Add role/task/target checks and narrowly bound grants in your learner copy, with principal, operation, target, arguments and expiry. Test allowed own-record work plus wrong target, wrong arguments, expired grant and reuse. Baseline code has no grant/ownership service. Submit the proposed matrix and negative tests even if no integrated run is available; leave actual enforcement claims NOT_RUN until observed.
