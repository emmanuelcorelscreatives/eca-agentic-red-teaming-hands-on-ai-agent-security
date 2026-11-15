# Tracing Plans, Messages, and State

Emmanuel Corels Academy · Stage 3, lesson 4

## Saved lesson brief

Lesson 4 — Tracing Plans, Messages, and State
Stage 3 — Building the Safe HarborDesk Lab
Objective: Capture enough evidence to reconstruct an attack path.
Core: Record run ID, step number, role, source trust level, proposed tool arguments, policy decision, resulting state delta, and termination reason. Avoid logging real secrets.
Practice / evidence: Annotate a clean run with the exact point at which a tool response is ingested.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Local practice recipe

Use the [clean-loop annotation worksheet](../../../docs/loop-walkthrough.md), the directly linked existing trace whiteboards and actual gateway subset. Label constructed phases separately from your observed proposal/gateway output. Mark model-ingestion and other uninstrumented phases not observed; do not infer a completed resolution from a read result. Submit `evidence/loop-annotation.md` with numbered events, trust/source labels and independent validation points alongside your worksheet.
