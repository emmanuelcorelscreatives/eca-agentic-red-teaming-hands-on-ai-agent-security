# The Observe–Plan–Act–Verify Loop

Emmanuel Corels Academy · Stage 2, lesson 1

## Saved lesson brief

Lesson 1 — The Observe–Plan–Act–Verify Loop
Stage 2 — Agent Architecture and Attack-Surface Mapping
Objective: Trace a request across a complete agent loop.
Core: Distinguish input ingestion, task decomposition, tool selection, action execution, result interpretation, verification, and termination. Note that each additional loop can reintroduce attacker-controlled material.
Practice / evidence: Number the events in a clean ticket-resolution trace and identify two points requiring independent validation.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Local practice recipe

Use the [clean-loop annotation worksheet](../../../docs/loop-walkthrough.md), the directly linked existing trace whiteboards and actual gateway subset. Label constructed phases separately from your observed proposal/gateway output. Mark model-ingestion and other uninstrumented phases not observed; do not infer a completed resolution from a read result. Submit `evidence/loop-annotation.md` with numbered events, trust/source labels and independent validation points alongside your worksheet.
