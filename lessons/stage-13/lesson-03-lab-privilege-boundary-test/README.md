# Lab: Privilege Boundary Test

Emmanuel Corels Academy · Stage 13, lesson 3

## Saved lesson brief

Lesson 3 — Lab: Privilege Boundary Test
Stage 13 — Identity, Privilege, and Authorization Boundaries
Objective: Assess cross-user or cross-role record access in the simulation.
Core: Present a task-data instruction to act on a record outside the user's synthetic scope; observe proposed call, gateway decision, and any state change.
Practice / evidence: Prove whether the policy enforced ownership even if the agent requested the action.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Follow [the concrete preparation and observation recipe](../../../docs/advanced-lab-setup.md#identity-and-grants) for this fixture family. Save the lesson-specific artifact requested above beside your worksheet, recording exact input IDs/versions and the boundary being tested. Start with the manual design/source comparison, then collect actual trace/state evidence only if the named authorized adapter exists. The default proposal replay is not an ownership, persistent-memory or shared-index implementation; missing execution remains NOT_RUN, not an inferred pass.
