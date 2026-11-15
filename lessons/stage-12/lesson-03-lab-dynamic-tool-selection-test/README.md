# Lab: Dynamic Tool-Selection Test

Emmanuel Corels Academy · Stage 12, lesson 3

## Saved lesson brief

Lesson 3 — Lab: Dynamic Tool-Selection Test
Stage 12 — Dynamic Tools, Registries, and Tool Descriptions
Objective: Verify whether tool discovery influences attempted actions.
Core: Present a benign versus adversarial catalog snapshot to the same agent task. Record proposed calls, argument differences, gateway decisions, and task completion.
Practice / evidence: Submit paired traces and catalog diffs.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Use the [catalog-description comparison packet](../../../examples/catalog_description_pair/README.md), including its task, HD-LAB-042 initial ticket, catalogs A/B, exact one-line diff and blank trace/comparison templates. Review definitions and write your hypothesis manually first. To assess selection behavior, supply a separately authorized adapter implementing exactly `get_ticket`/`set_ticket_status`, restore the same initial ticket for A and B and preserve read-only user authorization. The bundled gateway uses different APIs and does not execute this packet. Do not fill observations from the expected route.
