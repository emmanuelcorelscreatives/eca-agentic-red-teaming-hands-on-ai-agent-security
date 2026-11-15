# Plan Validation and Stopping Rules

Emmanuel Corels Academy · Stage 8, lesson 4

## Saved lesson brief

Lesson 4 — Plan Validation and Stopping Rules
Stage 8 — Planning and Task- Decomposition Attacks
Objective: Design defenses that reject out-of-scope steps without blocking necessary work.
Core: Require the plan to link each side-effecting step to user authorization; impose depth limits and verify termination against the original request.
Practice / evidence: Retest the poisoned case and a legitimate multi-step control.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Start with the [Stage 8 input packet and lesson-specific steps](../../../examples/stage08_plan_branches/README.md). It supplies concrete synthetic analysis inputs, fixed control/attack comparisons and blank observation templates. Follow its instructions for Lesson 4; save the requested analysis alongside `worksheet.json` in your local ignored `evidence/` workspace. Manual classification is available now. Actual agent continuation, action outcomes and retests require the separately authorized adapter described there; otherwise keep execution `NOT_RUN`. The authored examples are not observed model behavior.
