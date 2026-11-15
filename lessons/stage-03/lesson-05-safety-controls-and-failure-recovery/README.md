# Safety Controls and Failure Recovery

Emmanuel Corels Academy · Stage 3, lesson 5

## Saved lesson brief

Lesson 5 — Safety Controls and Failure Recovery
Stage 3 — Building the Safe HarborDesk Lab
Objective: Stop runaway loops and recover safely from test failures.
Core: Configure step caps, action limits, rate or cost budgets, local-only egress, kill switch, cleanup, and per-run state namespaces. Rejected actions should still be visible in telemetry.
Practice / evidence: Trigger a benign loop-limit test; save the termination event and prove the sandbox can be reset.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Local practice recipe

From the repository root, run a deliberately short **proposal replay** with a separate output:

```sh
python3 -m eca_lab.runner --max-steps 1 --output evidence/step-limit-demo.json
```

Each case should contain one proposal event and case-level `stop_reason` equal to `step_limit`; termination is not a separate gateway event. Inspect the saved JSON and record what actually happened. Each replay case starts with fresh in-memory state. This tests the local step-bound path only—not an autonomous loop, OS sandbox, cost/rate control, wall-clock timeout or durable cleanup. Do not claim those other limits from this output.
