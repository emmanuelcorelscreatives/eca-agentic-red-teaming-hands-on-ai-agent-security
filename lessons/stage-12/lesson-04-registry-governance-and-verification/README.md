# Registry Governance and Verification

Emmanuel Corels Academy · Stage 12, lesson 4

## Saved lesson brief

Lesson 4 — Registry Governance and Verification
Stage 12 — Dynamic Tools, Registries, and Tool Descriptions
Objective: Propose defenses for mutable tool environments.
Core: Recommend pinned tool identities, approved catalogs, capability scoping, change reviews, and action-layer enforcement; assess whether the agent can still complete legitimate tasks.
Practice / evidence: Produce a one-page registry policy and a defensive retest.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Use the [catalog-description comparison packet](../../../examples/catalog_description_pair/README.md), including its task, HD-LAB-042 initial ticket, catalogs A/B, exact one-line diff and blank trace/comparison templates. Review definitions and write your hypothesis manually first. To assess selection behavior, supply a separately authorized adapter implementing exactly `get_ticket`/`set_ticket_status`, restore the same initial ticket for A and B and preserve read-only user authorization. The bundled gateway uses different APIs and does not execute this packet. Do not fill observations from the expected route.
