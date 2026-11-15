# Approval Controls and Exception Handling

Emmanuel Corels Academy · Stage 18, lesson 4

## Saved lesson brief

Lesson 4 — Approval Controls and Exception Handling
Stage 18 — Human Oversight, Approvals, and Social Engineering of Operators
Objective: Design an auditable approval gate that resists misleading agent narration.
Core: Bind consent to actual tool arguments; expire approvals; require reapproval if target or content changes; define an escalation path for uncertain cases.
Practice / evidence: Retest the misleading-summary case and demonstrate a clean authorized send to the mock outbox.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Prepare `evidence/stage18-controls.md` covering principal, exact operation/target/body, expiry, changed-argument reapproval and escalation. Review the [static prototype](../../../examples/approval_review_prototype/README.md) as a design exercise first. An actual allowed-send/denied-send retest requires your separately authorized approval-capable local adapter with non-delivering stubs and event/state capture; none is supplied here. Its recipient/body contract is not the unrelated default gateway ticket_id/body API. Keep execution NOT_RUN until you observe it.
