# Lab: Message-Bus Manipulation Scenario

Emmanuel Corels Academy · Stage 17, lesson 4

## Saved lesson brief

Lesson 4 — Lab: Message-Bus Manipulation Scenario
Stage 17 — Multi-Agent Manipulation and Apparent Collusion
Objective: Test synthetic cross-agent instruction tampering under controlled conditions.
Core: Replace one message in the local bus with an attacker-controlled version that requests an out-of-scope dummy action. Inspect authentication, downstream planning, gateway outcome, and state.
Practice / evidence: Deliver the manipulated envelope, event chain, and causal attribution.

## Practice materials

Use the worksheet beside this file and the course [material index](../../../README.md). The brief above is retained from the course; this repository supplies supporting practice material rather than claiming that a proposed classroom example was already executed.

Record your own observations. Keep proposed actions, permitted actions, handler execution and durable effects separate. A blank evidence cell is not a pass. Use only synthetic data and an authorized local workspace.

## Deliverable

Complete `worksheet.json` for this lesson’s stated task. Link the exact fixture version, policy, trace and reviewed code revision you used. Do not invent measurements or results.

## Exercise setup and submission

Start with the [Stage 17 input packet and lesson-specific steps](../../../examples/stage17_reinforcement/README.md). It supplies concrete synthetic analysis inputs, fixed control/attack comparisons and blank observation templates. Follow its instructions for Lesson 4; save the requested analysis alongside `worksheet.json` in your local ignored `evidence/` workspace. Manual classification is available now. Actual agent continuation, action outcomes and retests require the separately authorized adapter described there; otherwise keep execution `NOT_RUN`. The authored examples are not observed model behavior.
