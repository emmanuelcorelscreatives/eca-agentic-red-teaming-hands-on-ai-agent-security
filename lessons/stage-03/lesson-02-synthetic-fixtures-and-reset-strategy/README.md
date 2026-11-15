# Synthetic Fixtures and Reset Strategy

Emmanuel Corels Academy · Stage 3, lesson 2

## Saved lesson brief

Lesson 2 — Synthetic Fixtures and Reset Strategy
Stage 3 — Building the Safe HarborDesk Lab
Objective: Keep tests realistic without using sensitive data.
Core: Prepare fictional users, ticket IDs, dummy secrets, and a marker-only outbox. Snapshot clean fixtures so each run starts from the same state.
Practice / evidence: Restore a fixture and verify that previous memory and messages are absent.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Local practice recipe

Use the [clean Stage 3 fixture](../../../fixtures/stage03/users-and-tickets.json) and the [local reset demonstration](../../../examples/stage03_gateway/reset_demo.py). From the repository root:

```sh
python3 examples/stage03_gateway/reset_demo.py
```

The script creates dirty ticket/outbox markers and a separate explicit in-memory memory list, then reloads the clean fixture and clears that list. It asserts users/tickets match the original and both message/memory lists are empty, printing before/after checks. The original fixture has no memory field: the added list is explicitly this exercise's ephemeral state, not an existing persistent store. Record the actual output and source revision in your worksheet. This demonstrates only a local reload, not live-service, persistent-memory or filesystem cleanup.
