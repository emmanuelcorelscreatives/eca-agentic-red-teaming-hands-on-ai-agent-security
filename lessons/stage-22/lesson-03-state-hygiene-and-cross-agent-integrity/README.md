# State Hygiene and Cross-Agent Integrity

Emmanuel Corels Academy · Stage 22, lesson 3

## Saved lesson brief

Lesson 3 — State Hygiene and Cross-Agent Integrity
Stage 22 — Mitigation Engineering and Purple-Team Validation
Objective: Prevent poisoned material from gaining authority across sessions or agents.
Core: Attach provenance to memories and retrieved results; control writers and readers; authenticate message envelopes; add expiry, quarantine, and rollback paths.
Practice / evidence: Retest one persistence case and one forged-handoff case.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Before executing, follow [the capstone/retest prerequisites and reset recipe](../../../docs/advanced-lab-setup.md#mitigation-and-capstone-runs). Bring your previously authored scenario, authorized adapter, initial snapshot, exact attack diff and existing invariant/scoring rules. For this lesson submit: Retest one persistence case and one forged-handoff case. Save actual observed traces and input/state references in your ignored evidence workspace, not invented outcomes. The proposal replay/category slide does not execute this assessment. If any prerequisite is missing, submit a planning/trace-analysis document identifying the gap and keep execution NOT_RUN.
