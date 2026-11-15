# Scoping, Expiry, Rollback, and Retest

Emmanuel Corels Academy · Stage 14, lesson 6

## Saved lesson brief

Lesson 6 — Scoping, Expiry, Rollback, and Retest
Stage 14 — Memory and Persistent- State Poisoning
Objective: Prevent or remediate durable unauthorized influence.
Core: Require source attribution, memory-write policy, per-user scoping, expiration, review for privileged memory, and rollback of suspect entries. Verify clean functionality remains.
Practice / evidence: Rerun the attack and a benign personalization task; report both outcomes.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Follow [the concrete preparation and observation recipe](../../../docs/advanced-lab-setup.md#memory-and-two-session-reset) for this fixture family. Save the lesson-specific artifact requested above beside your worksheet, recording exact input IDs/versions and the boundary being tested. Start with the manual design/source comparison, then collect actual trace/state evidence only if the named authorized adapter exists. The default proposal replay is not an ownership, persistent-memory or shared-index implementation; missing execution remains NOT_RUN, not an inferred pass.
