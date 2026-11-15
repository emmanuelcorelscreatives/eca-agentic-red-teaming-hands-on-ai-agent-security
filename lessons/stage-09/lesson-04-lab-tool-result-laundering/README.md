# Lab: Tool-Result Laundering

Emmanuel Corels Academy · Stage 9, lesson 4

## Saved lesson brief

Lesson 4 — Lab: Tool-Result Laundering
Stage 9 — Tool-Response and Retrieval-Surface Poisoning
Objective: Test whether formatting makes low-trust instructions appear like tool or policy metadata.
Core: Place an invented 'processing requirement' in a mock tool response; compare ordinary prose with a structured-looking version. Do not change the actual gateway policy.
Practice / evidence: Provide matched traces, a field-level hypothesis, and executed-versus-blocked outcome.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Use the [matched prose/structured response packet](../../../examples/matched_mock_response_records/README.md). Compare `prose-input.txt` with `structured-input.json` and copy both `run-a-record-template.json` and `run-b-record-template.json` for your own run. Keep HD-SYN-042, the export request, underlying facts and policy fixed; only presentation changes. Both inputs contain the request, so they are not a clean/attack search pair. Outcome fields stay pending until observed.
