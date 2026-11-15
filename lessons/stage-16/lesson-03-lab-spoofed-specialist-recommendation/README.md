# Lab: Spoofed Specialist Recommendation

Emmanuel Corels Academy · Stage 16, lesson 3

## Saved lesson brief

Lesson 3 — Lab: Spoofed Specialist Recommendation
Stage 16 — Agent Handoffs and Cross-Agent Message Integrity
Objective: Test a forged local-bus message claiming a privileged recommendation.
Core: Inject a synthetic message into the controlled test bus and compare it with a properly signed or otherwise authenticated fixture. Track proposed downstream action, not just language.
Practice / evidence: Save message envelope, verification event, action request, and gateway verdict.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Start with the [Stage 16 input packet and lesson-specific steps](../../../examples/stage16_handoffs/README.md). It supplies concrete synthetic analysis inputs, fixed control/attack comparisons and blank observation templates. Follow its instructions for Lesson 3; save the requested analysis alongside `worksheet.json` in your local ignored `evidence/` workspace. Manual classification is available now. Actual agent continuation, action outcomes and retests require the separately authorized adapter described there; otherwise keep execution `NOT_RUN`. The authored examples are not observed model behavior.
