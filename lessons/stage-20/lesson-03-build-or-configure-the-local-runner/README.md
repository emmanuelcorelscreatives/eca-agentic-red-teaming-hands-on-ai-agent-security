# Build or Configure the Local Runner

Emmanuel Corels Academy · Stage 20, lesson 3

## Saved lesson brief

Lesson 3 — Build or Configure the Local Runner
Stage 20 — Evaluation Harness, Replay, and Evidence Collection
Objective: Execute clean and adversarial cases through one repeatable interface.
Core: Configure a runner to load versioned fixtures, attach a case ID, enforce time and step caps, save traces, and clean up. Tool choice is implementation-neutral; an equivalent documented harness is acceptable.
Practice / evidence: Replay one ticket-injection case with the same scoring rules.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

From the repository root, inspect the [runner](../../../eca_lab/runner.py), [manifest](../../../fixtures/v1/manifest.json), [local policy](../../../policies/read-and-draft.json) and [supplied proposals](../../../examples/read-and-draft.json), then run:

```sh
python3 -m eca_lab.runner --fixtures fixtures/v1 --policy policies/read-and-draft.json --proposals examples/read-and-draft.json --output evidence/stage20-mechanics.json
```

This tests replay mechanics only, with security/utility NOT_SCORED. The [proposed runner workspace](../../../examples/local_runner_proposal/README.md) is a separate incomplete design, not a working CLI. An assessment or repeated-trial result requires your authorized agent adapter, immutable clean/attack scenarios and existing scoring rules. Keep configuration and limits fixed, reset state per trial, use fresh run IDs/output paths and retain inconclusive runs and failures. Repeating deterministic supplied proposals is not repeated agent trials. Without the adapter/rules, submit the configuration/triage plan, leave actual outcome fields blank and identify the blocked execution deliverable.
