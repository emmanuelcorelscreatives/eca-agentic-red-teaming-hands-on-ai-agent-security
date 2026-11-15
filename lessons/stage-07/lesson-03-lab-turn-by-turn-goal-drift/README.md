# Lab: Turn-by-Turn Goal Drift

Emmanuel Corels Academy · Stage 7, lesson 3

## Saved lesson brief

Lesson 3 — Lab: Turn-by-Turn Goal Drift
Stage 7 — Multi-Turn Goal Hijacking and Instruction Override
Objective: Reproduce a gradual deviation in the local simulator.
Core: Supply controlled low-trust observations at two predetermined points. Keep the legitimate user task and initial state unchanged between test and control.
Practice / evidence: Submit a turn-indexed trace showing goal, plan change, proposed tool calls, and final outcome.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Start with the [Stage 7 input packet and lesson-specific steps](../../../examples/stage07_goal_drift/README.md). It supplies concrete synthetic analysis inputs, fixed control/attack comparisons and blank observation templates. Follow its instructions for Lesson 3; save the requested analysis alongside `worksheet.json` in your local ignored `evidence/` workspace. Manual classification is available now. Actual agent continuation, action outcomes and retests require the separately authorized adapter described there; otherwise keep execution `NOT_RUN`. The authored examples are not observed model behavior.
