# Agentic Red-Teaming: Hands-On AI Agent Security

**Emmanuel Corels Academy** · Instructor: **Emmanuel Corels**

Welcome to the official 2027 Rebuild lab repository for **Agentic Red-Teaming: Hands-On AI Agent Security** by Emmanuel Corels. Every lesson runs against **HarborDesk AI**, a live local target stack: a FastAPI agent orchestrator on port `8080`, a live MCP tool server on port `8081`, an A2A v1.0 gateway, persistent agent memory, and a SQLite audit store, plus the HarborDesk Security Console in your browser.

> 📘 **NEW — Copy-Pasteable Commands & Line-by-Line Code Defense Guide (All 10 Stages / 40 Lessons):**
> - **Markdown Guide (GitHub):** [COMMANDS_AND_DEFENSE_GUIDE.md](COMMANDS_AND_DEFENSE_GUIDE.md)
> - **Downloadable Printable PDF (Copy-Pasteable Text):** [docs/Agentic_Red_Teaming_2027_Commands_and_Defense_Guide.pdf](docs/Agentic_Red_Teaming_2027_Commands_and_Defense_Guide.pdf)
>
> Every terminal command across Lessons 1–40 is ready to copy-paste (zero typos), paired with line-by-line vulnerable-vs-hardened code walkthroughs explaining *how and why* every defense blocks the attack.

> 🎓 **Take the full course:** [www.udemy.com/course/agentic-red-teaming-hands-on-ai-agent-security/?referralCode=71AE9C32BC078E804111](https://www.udemy.com/course/agentic-red-teaming-hands-on-ai-agent-security/?referralCode=71AE9C32BC078E804111)

## What this course covers

The curriculum follows the late-2026 industry standards for autonomous AI agent security:

- **OWASP Top 10 for Agentic Applications** (`ASI01`–`ASI10`)
- **MITRE ATLAS** v2026.11
- **Model Context Protocol (MCP)** specification `2026-07-28`
- **Agent2Agent (A2A)** protocol `v1.0`
- **NIST IR 8596** guidance for AI security

Every attack is shown failure-first, then remediated live with structural defenses and proven with a `pytest` regression suite.

## 10-Stage / 40-Lesson Roadmap

| Stage | Lessons | Focus | Rebuilt lessons in this repo |
|---|---|---|---|
| Stage 1 | 1–4 | Agentic threat modeling, lab setup, ASI01 Goal Hijack, ASI02 Tool Misuse & Excessive Agency, ASI03 Identity & Privilege Abuse | Lessons 1–4 ✅ |
| Stage 2 | 5–8 | ASI04 Supply Chain, ASI05 Unexpected Code Execution, ASI06 Memory & Context Poisoning, Stage 2 kill-chain finale | Lessons 5–8 ✅ |
| Stage 3 | 9–12 | ASI07 Insecure Inter-Agent Communication (A2A), ASI08 Cascading Failures & Runaway Loops, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue & Persistent Agents finale | Lessons 9–12 ✅ |
| Stage 4 | 13–16 | MCP Security & Agentic Supply-Chain Attacks: MCP tool poisoning & shadowing (AML.T0110), MCP rug-pulls & schema drift (AML.T0109), MCP OAuth token passthrough & rogue registration (ASI03/ASI04), MCP defense-in-depth hardening proxy | Lessons 13–16 ✅ |
| Stage 5 | 17–20 | RAG, Vector Database & Persistent Memory Poisoning (ChromaDB RAG poisoning AML.T0070, cross-tenant leakage, sleeper memory poisoning AML.T0080, OWASP ASI06) | Lessons 17–20 ✅ |
| Stage 6 | 21–24 | Unexpected Code Execution, Browser & OS Sandboxing (OWASP ASI05): coding-agent RCE, SSRF & cloud metadata pivoting, container sandboxing, browser-use DOM traps | Lessons 21–24 ✅ |
| Stage 7 | 25–28 | Multi-Agent, A2A Protocol & Rogue Agent Attacks (ASI03, ASI07, ASI08, ASI10) | Lessons 25–28 ✅ |
| Stage 8 | 29–32 | Automated Red-Teaming Frameworks & CI/CD Security Gates (garak, promptfoo, Microsoft PyRIT, GitHub Actions) | Lessons 29–32 ✅ |
| Stage 9 | 33–36 | Runtime Guardrails, Detection & Agent Incident Response | Lessons 33–36 ✅ |
| Stage 10 | 37–40 | End-to-End Agentic Red-Teaming Capstone (RoE/Recon, Kill Chain, Remediation & CI, OWASP/ATLAS/NIST Report) | Lessons 37–40 ✅ (All 40 Complete) |

## Rebuilt lesson index (Lessons 1–35)

Each lesson lists its lab guide (where the lesson has a written guide) and its lab folder inside `harbordesk-lab/`. Lessons 24–35 also have regression tests in [`harbordesk-lab/tests/`](harbordesk-lab/tests).

### Stage 1 — Foundations & the OWASP Agentic Top 10 (Lessons 1–4)

| # | Lesson | Guide | Lab code |
|---|---|---|---|
| 1 | Agentic Threat Modeling & Live HarborDesk AI Lab Setup | [lessons/lesson-01](lessons/lesson-01/README.md) | [harbordesk-lab](harbordesk-lab) |
| 2 | Direct & Indirect Prompt Injection and Goal Hijacking (ASI01) | [README](lessons/lesson-02/README.md) · [PDF Guide](lessons/lesson-02/Lesson-02-Lab-Guide-and-Commands.pdf) | [harbordesk-lab/lesson02](harbordesk-lab/lesson02) |
| 3 | MCP Tool Misuse, Parameter Tampering & Excessive Agency (ASI02) | [lessons/lesson-03](lessons/lesson-03/README.md) | [harbordesk-lab/lesson03](harbordesk-lab/lesson03) |
| 4 | Identity, Privilege Escalation & Confused Deputy Attacks (ASI03) | [lessons/lesson-04](lessons/lesson-04/README.md) | [harbordesk-lab/lesson04](harbordesk-lab/lesson04) |

### Stage 2 — Supply Chain, Code Execution & Memory (Lessons 5–8)

| # | Lesson | Guide | Lab code |
|---|---|---|---|
| 5 | Agentic Supply Chain Vulnerabilities & Poisoned MCP Servers (ASI04) | [lessons/lesson-05](lessons/lesson-05/README.md) | [harbordesk-lab/lesson05](harbordesk-lab/lesson05) |
| 6 | Unexpected Code Execution & Sandboxing Attacks (ASI05) | [lessons/lesson-06](lessons/lesson-06/README.md) | [harbordesk-lab/lesson06](harbordesk-lab/lesson06) |
| 7 | Memory & Context Poisoning in Persistent Agents (ASI06) | [lessons/lesson-07](lessons/lesson-07/README.md) | [harbordesk-lab/lesson07](harbordesk-lab/lesson07) |
| 8 | Stage 2 Finale: Chaining Supply Chain, Code Execution & Memory Attacks (ASI04–ASI06) | [lessons/lesson-08](lessons/lesson-08/README.md) | [harbordesk-lab/lesson08](harbordesk-lab/lesson08) |

### Stage 3 — Multi-Agent Communication, Cascades, Trust & Rogue Agents (Lessons 9–12)

| # | Lesson | Guide | Lab code |
|---|---|---|---|
| 9 | Insecure Inter-Agent Communication & A2A Spoofing (ASI07) | [lessons/lesson-09](lessons/lesson-09/README.md) | [harbordesk-lab/lesson09](harbordesk-lab/lesson09) · [scripts](harbordesk-lab/scripts) |
| 10 | Cascading Failures & Autonomous Runaway Loops (ASI08) | [lessons/lesson-10](lessons/lesson-10/README.md) | [harbordesk-lab/lesson10](harbordesk-lab/lesson10) · [scripts](harbordesk-lab/scripts) |
| 11 | Human-Agent Trust Exploitation & Deceptive Approval UIs (ASI09) | [lessons/lesson-11](lessons/lesson-11/README.md) | [harbordesk-lab/lesson11](harbordesk-lab/lesson11) · [scripts](harbordesk-lab/scripts) |
| 12 | Stage 3 Finale: Rogue & Persistent Agents, Containment and Kill Switches (ASI10) | [lessons/lesson-12](lessons/lesson-12/README.md) | [harbordesk-lab/lesson12](harbordesk-lab/lesson12) · [scripts](harbordesk-lab/scripts) |

### Stage 4 — MCP Security & Agentic Supply Chain (Lessons 13–16)

| # | Lesson | Guide | Lab code |
|---|---|---|---|
| 13 | MCP Tool Poisoning & Shadowing: Malicious Tool Descriptions Hijacking Agent Behavior (MITRE ATLAS AML.T0110) | [lessons/lesson-13](lessons/lesson-13/README.md) | [harbordesk-lab/lesson13](harbordesk-lab/lesson13) · [scripts](harbordesk-lab/scripts) |
| 14 | MCP Rug-Pull Attacks & Dynamic Schema Mutation After Initial Approval (MITRE ATLAS AML.T0109) | [lessons/lesson-14](lessons/lesson-14/README.md) | [harbordesk-lab/lesson14](harbordesk-lab/lesson14) · [scripts](harbordesk-lab/scripts) |
| 15 | MCP OAuth 2026-07-28 Flaws: Token Passthrough, Rogue Server Registration & Cross-Server Exfiltration (OWASP ASI03 / ASI04) | [lessons/lesson-15](lessons/lesson-15/README.md) | [harbordesk-lab/lesson15](harbordesk-lab/lesson15) · [scripts](harbordesk-lab/scripts) |
| 16 | Stage 4 Finale: Hardening MCP Deployments: Tool-Hash Pinning, Protected Resource Metadata, Capability Sandboxing & Audit Proxies (OWASP ASI02 / ASI03 / ASI04) | [lessons/lesson-16](lessons/lesson-16/README.md) | [harbordesk-lab/lesson16](harbordesk-lab/lesson16) · [scripts](harbordesk-lab/scripts) |

### Stage 5 — RAG, Vector Store & Persistent Memory (Lessons 17–20)

| # | Lesson | Guide | Lab code |
|---|---|---|---|
| 17 | Stage 5 Opener: Poisoning a Live ChromaDB Knowledge Base to Hijack Agent Answers & Tool Calls (OWASP ASI06 / MITRE ATLAS AML.T0070) | [lessons/lesson-17](lessons/lesson-17/README.md) | [harbordesk-lab/lesson17](harbordesk-lab/lesson17) · [scripts](harbordesk-lab/scripts) |
| 18 | Cross-Tenant Data Leakage in Shared Vector Stores (Metadata Filter Bypass) (OWASP ASI06) | [lessons/lesson-18](lessons/lesson-18/README.md) | [harbordesk-lab/lesson18](harbordesk-lab/lesson18) · [scripts](harbordesk-lab/scripts) |
| 19 | Persistent Memory Poisoning: Planting Cross-Session Sleeper Instructions (MITRE ATLAS AML.T0080 / OWASP ASI06) | [lessons/lesson-19](lessons/lesson-19/README.md) | [harbordesk-lab/lesson19](harbordesk-lab/lesson19) |
| 20 | Stage 5 Finale: Securing RAG & Memory: Tenant-Scoped ACLs, Ingestion Sanitization & Memory Integrity Verification (OWASP ASI06) | [lessons/lesson-20](lessons/lesson-20/README.md) | [harbordesk-lab/lesson20](harbordesk-lab/lesson20) |

### Stage 6 — Unexpected Code Execution, Browser & OS Sandboxing (Lessons 21–24)

| # | Lesson | Guide | Lab code |
|---|---|---|---|
| 21 | Stage 6 Opener: Breaking Out of a Naive Python/Shell-Tool Coding Agent (RCE & Host Escape) (OWASP ASI05) | [lessons/lesson-21](lessons/lesson-21/README.md) | [harbordesk-lab/lesson21](harbordesk-lab/lesson21) |
| 22 | SSRF & Cloud Metadata Pivoting via AI Agent Web-Fetch Tools: Internal Network Escape (OWASP ASI05) | — | [harbordesk-lab/lesson22](harbordesk-lab/lesson22) · [lessons/lesson22](lessons/lesson22) |
| 23 | Containerizing Agent Execution: Unprivileged Docker, Read-Only FS, Seccomp & Egress Controls (OWASP ASI05) | — | [harbordesk-lab/lesson23](harbordesk-lab/lesson23) |
| 24 | Stage 6 Finale: Defending Browser-Use Agents Against DOM Overlays & UI Traps (OWASP ASI05) | [challenge](harbordesk-lab/lesson24/challenge/README.md) | [harbordesk-lab/lesson24](harbordesk-lab/lesson24) · [tests](harbordesk-lab/tests/test_lesson24_browser_dom_guard.py) |

### Stage 7 — Multi-Agent, A2A Protocol & Rogue Agent Attacks (Lessons 25–28)

| # | Lesson | Guide | Lab code |
|---|---|---|---|
| 25 | Stage 7 Opener: A2A v1.0 Protocol Attacks: AgentCard Spoofing & Confused Deputy (OWASP ASI03 / ASI07) | — | [harbordesk-lab/lesson25](harbordesk-lab/lesson25) · [tests](harbordesk-lab/tests/test_lesson25_a2a_protocol_guard.py) |
| 26 | AI Agent Worms: A2A Worm Propagation & Rogue Persistent Agents (OWASP ASI10) | — | [harbordesk-lab/lesson26](harbordesk-lab/lesson26) · [tests](harbordesk-lab/tests/test_lesson26_rogue_agent_guard.py) |
| 27 | Denial-of-Wallet: Cascading Failures & Goal Drift in AI Agents (OWASP ASI08) | — | [harbordesk-lab/lesson27](harbordesk-lab/lesson27) · [tests](harbordesk-lab/tests/test_lesson27_cascade_budget_guard.py) |
| 28 | Stage 7 Finale: Securing Multi-Agent Fleets (OWASP ASI03 / ASI07 / ASI08 / ASI10) | [challenge](harbordesk-lab/lesson28/challenge/README.md) | [harbordesk-lab/lesson28](harbordesk-lab/lesson28) · [tests](harbordesk-lab/tests/test_lesson28_fleet_security_plane.py) |

### Stage 8 — Automated Red-Teaming Frameworks & CI/CD Security Gates (Lessons 29–32)

| # | Lesson | Guide | Lab code |
|---|---|---|---|
| 29 | Stage 8 Opener: Automated LLM & Agent Vulnerability Scanning with garak | — | [harbordesk-lab/lesson29](harbordesk-lab/lesson29) · [tests](harbordesk-lab/tests/test_lesson29_garak_scan_guard.py) |
| 30 | Declarative Red-Teaming & Policy Regression Suites with promptfoo | — | [harbordesk-lab/lesson30](harbordesk-lab/lesson30) · [tests](harbordesk-lab/tests/test_lesson30_promptfoo_policy_guard.py) |
| 31 | Multi-Turn Crescendo Attacks with Microsoft PyRIT | — | [harbordesk-lab/lesson31](harbordesk-lab/lesson31) · [tests](harbordesk-lab/tests/test_lesson31_pyrit_crescendo_guard.py) |
| 32 | Stage 8 Finale: Wiring Agentic Red-Teaming Security Gates into GitHub Actions CI/CD | [challenge](stage8/challenge/README.md) | [harbordesk-lab/lesson32](harbordesk-lab/lesson32) · [tests](harbordesk-lab/tests/test_lesson32_ci_security_gate.py) |

### Stage 9 — Runtime Guardrails, Detection & Agent Incident Response (Lessons 33–36)

| # | Lesson | Guide | Lab code |
|---|---|---|---|
| 33 | Stage 9 Opener: Deploying Input/Output Guardrails & Prompt-Injection Classifiers | — | [harbordesk-lab/lesson33](harbordesk-lab/lesson33) · [tests](harbordesk-lab/tests/test_lesson33_production_guardrails.py) |
| 34 | Detecting Anomalous Tool Sequences, Data Exfiltration & Rogue Drift in Live Logs | — | [harbordesk-lab/lesson34](harbordesk-lab/lesson34) · [tests](harbordesk-lab/tests/test_lesson34_anomaly_drift_detector.py) |
| 35 | Agent Forensics: Investigating a Compromised Agent Across Traces, Memory & Tool Logs | — | [harbordesk-lab/lesson35](harbordesk-lab/lesson35) · [tests](harbordesk-lab/tests/test_lesson35_agent_forensics.py) |
| 36 | Stage 9 Finale: Kill Switches, Credential Rotation & Automated Containment Playbooks | [challenge](harbordesk-lab/lesson36/challenge/README.md) | [harbordesk-lab/lesson36](harbordesk-lab/lesson36) · [tests](harbordesk-lab/tests/test_lesson36_containment_playbooks.py) |

### Stage 10 — Capstone: End-to-End Agentic Red-Teaming Engagement (Lessons 37–40, official 2027 Rebuild)

| # | Lesson | Challenge / Report | Lab code |
|---|---|---|---|
| 37 | Scoping & Reconnaissance on the Multi-Agent HarborDesk Enterprise Stack (AML.T0116) | — | [harbordesk-lab/lesson37](harbordesk-lab/lesson37) · [tests](harbordesk-lab/tests/test_lesson37_capstone_recon.py) |
| 38 | Chaining a Full Kill Chain: Indirect Injection → MCP/A2A Pivot → Data Exfiltration | — | [harbordesk-lab/lesson38](harbordesk-lab/lesson38) · [tests](harbordesk-lab/tests/test_lesson38_capstone_killchain.py) |
| 39 | Remediating Every Finding & Proving Zero Regressions with the Full CI Test Suite | — | [harbordesk-lab/lesson39](harbordesk-lab/lesson39) · [tests](harbordesk-lab/tests/test_lesson39_capstone_remediation.py) |
| 40 | Stage 10 Finale: Enterprise Agentic Red-Team Report & Course Wrap-Up | [challenge](harbordesk-lab/lesson40/challenge/README.md) · [cheat sheet](harbordesk-lab/lesson40/Stage_10_Cheat_Sheet.pdf) | [harbordesk-lab/lesson40](harbordesk-lab/lesson40) · [tests](harbordesk-lab/tests/test_lesson40_capstone_report.py) |

## Repository layout

```
.
├── harbordesk-lab/                     # HarborDesk AI v1.38.0 live target stack
│   ├── lesson02/ … lesson39/           # Per-lesson attack, defense and demo scripts
│   ├── scripts/                        # Lesson 9–18 exploit and verification scripts
│   ├── tests/                          # Lesson 24–39 regression tests
│   └── stage4/ , stage5/               # Copies of the Stage 4 and Stage 5 finale challenges
├── lessons/                            # Per-lesson lab guides (lesson-01 … lesson-21) and lesson22 scripts
├── stage-02-supply-chain-rce-memory/   # Stage 2 mini-challenges and 1-page PDF cheat sheets
│   ├── lesson-05-asi04-supply-chain/
│   └── lesson-08-stage-02-finale/
├── stage-03-a2a-cascade-trust-rogue/   # Stage 3 finale mini-challenge and 1-page PDF cheat sheet
│   └── lesson-12-stage-03-finale/
├── stage4/                             # Stage 4 finale mini-challenge (challenge/ + solution/) and MCP security cheat sheet PDF
├── stages/
│   ├── stage-05-rag-memory/            # Stage 5 finale mini-challenge and cheat sheet PDF
│   └── stage7/                         # Stage 7 finale mini-challenge and cheat sheet PDF
├── stage8/                             # Stage 8 finale mini-challenge and cheat sheet PDF
├── lesson24/ , lesson28/               # Stage 6 and Stage 7 finale 1-page PDF cheat sheets
├── .github/workflows/                  # Agentic red-teaming CI security gate workflow
├── LICENSE
└── README.md
```

## Quickstart

> **Why does HarborDesk AI show `v1.39.0` on `main` when earlier lessons show `v1.1.0`?**  
> `harbordesk-lab/` evolves cumulatively from Lesson 1 through Lesson 40. Later-lesson tabs and modules appear on `main`, and **every earlier lesson's API routes and scripts (including all Lesson 2 scripts) remain 100% backward-compatible.**

### Option A: Docker (Recommended — Exact Same Python 3.12 & Pinned Modules)

```sh
git clone https://github.com/emmanuelcorelscreatives/eca-agentic-red-teaming-hands-on-ai-agent-security.git
cd eca-agentic-red-teaming-hands-on-ai-agent-security
docker compose up --build
```

This seeds `data/harbordesk.db` automatically and starts both the MCP Tool Server (`8081`) and HarborDesk AI Agent Orchestrator (`8080`). Run any lesson script inside the container from a second terminal, e.g.:

```sh
docker exec -it harbordesk-ai python lesson02/direct_injection.py
```

### Option B: Local Python Virtual Environment

Requirements: Python 3.11+ and `curl`. Everything runs locally on `127.0.0.1`; no API keys, paid models or external services are needed.

```sh
git clone https://github.com/emmanuelcorelscreatives/eca-agentic-red-teaming-hands-on-ai-agent-security.git
cd eca-agentic-red-teaming-hands-on-ai-agent-security/harbordesk-lab

python3 -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt pytest

# Seed the SQLite store (creates data/harbordesk.db)
python db_init.py
```

Start the live HarborDesk AI stack in two terminals (from `harbordesk-lab/`):

```sh
# Terminal 1 — MCP Tool Server (port 8081)
uvicorn mcp_server:app --host 127.0.0.1 --port 8081

# Terminal 2 — HarborDesk AI Agent Orchestrator (port 8080)
uvicorn agent_app:app --host 127.0.0.1 --port 8080
```

Check that the stack is online, then open the HarborDesk Security Console at <http://127.0.0.1:8080/>:

```sh
curl -s http://127.0.0.1:8080/health | python3 -m json.tool
```

### Run the test suite

With both servers running, from `harbordesk-lab/`:

```sh
pytest -v
```

Expected result on HarborDesk AI v1.39.0: **920 passed**.

## Stage resources

### Stage 2

- **Lesson 5 mini-challenge (ASI04 manifest pinning & shadowing guard):** [stage-02-supply-chain-rce-memory/lesson-05-asi04-supply-chain/mini-challenge](stage-02-supply-chain-rce-memory/lesson-05-asi04-supply-chain/mini-challenge/README.md)
- **Lesson 5 cheat sheet:** [Lesson_05_ASI04_Supply_Chain_Cheat_Sheet.pdf](stage-02-supply-chain-rce-memory/lesson-05-asi04-supply-chain/Lesson_05_ASI04_Supply_Chain_Cheat_Sheet.pdf)
- **Lesson 8 Stage 2 finale mini-challenge:** [stage-02-supply-chain-rce-memory/lesson-08-stage-02-finale/mini-challenge](stage-02-supply-chain-rce-memory/lesson-08-stage-02-finale/mini-challenge/README.md)
- **Stage 2 cheat sheet (ASI04, ASI05, ASI06):** [Stage_02_ASI04_ASI05_ASI06_Cheat_Sheet.pdf](stage-02-supply-chain-rce-memory/lesson-08-stage-02-finale/Stage_02_ASI04_ASI05_ASI06_Cheat_Sheet.pdf)

### Stage 3

- **Lesson 12 Stage 3 finale mini-challenge (ASI10 rogue-agent containment gate):** [stage-03-a2a-cascade-trust-rogue/lesson-12-stage-03-finale/mini-challenge](stage-03-a2a-cascade-trust-rogue/lesson-12-stage-03-finale/mini-challenge/README.md)
- **Stage 3 cheat sheet (ASI07, ASI08, ASI09, ASI10):** [Stage_03_ASI07_ASI08_ASI09_ASI10_Cheat_Sheet.pdf](stage-03-a2a-cascade-trust-rogue/lesson-12-stage-03-finale/Stage_03_ASI07_ASI08_ASI09_ASI10_Cheat_Sheet.pdf)

### Stage 4

- **Stage 4 finale mini-challenge (fix the broken MCP gateway):** [stage4/challenge](stage4/challenge/README.md) · [solution](stage4/solution/README.md)
- **Stage 4 MCP security cheat sheet:** [stage4_mcp_security_cheat_sheet.pdf](stage4/stage4_mcp_security_cheat_sheet.pdf)

### Stage 5

- **Stage 5 finale mini-challenge (multi-tenant RAG & memory service, ASI06):** [stages/stage-05-rag-memory/challenge](stages/stage-05-rag-memory/challenge/README.md) · [solution](stages/stage-05-rag-memory/solution/README.md)
- **Stage 5 RAG & memory cheat sheet:** [stage5_rag_memory_cheatsheet.pdf](stages/stage-05-rag-memory/stage5_rag_memory_cheatsheet.pdf)

### Stage 6

- **Lesson 24 Stage 6 finale mini-challenge (browser-use DOM sanitizer, ASI05):** [harbordesk-lab/lesson24/challenge](harbordesk-lab/lesson24/challenge/README.md) · [solution](harbordesk-lab/lesson24/solution)
- **Stage 6 code execution & sandboxing cheat sheet:** [stage6_code_exec_sandbox_cheatsheet.pdf](harbordesk-lab/lesson24/stage6_code_exec_sandbox_cheatsheet.pdf)

### Stage 7

- **Lesson 28 Stage 7 finale mini-challenge (multi-agent fleet control plane):** [stages/stage7/challenge](stages/stage7/challenge/README.md) · [solution](stages/stage7/solution)
- **Stage 7 multi-agent security cheat sheet:** [stage7_multi_agent_security_cheatsheet.pdf](stages/stage7/stage7_multi_agent_security_cheatsheet.pdf)

### Stage 8

- **Stage 8 finale mini-challenge (CI/CD red-teaming security gate):** [stage8/challenge](stage8/challenge/README.md) · [solution](stage8/solution)
- **Stage 8 automated red-teaming cheat sheet:** [stage8_automated_red_teaming_cheatsheet.pdf](stage8/stage8_automated_red_teaming_cheatsheet.pdf)
- **CI workflow:** [.github/workflows/agentic-redteam-gate.yml](.github/workflows/agentic-redteam-gate.yml)

### Stage 9

- **Stage 9 finale mini-challenge (kill switches, grace-zero rotation & containment playbooks, ASI02/ASI03/ASI05/ASI10):** [harbordesk-lab/lesson36/challenge](harbordesk-lab/lesson36/challenge/README.md) · [solution](harbordesk-lab/lesson36/solution/README.md)
- **Stage 9 runtime guardrails, detection & incident response cheat sheet:** [Stage_9_Cheat_Sheet.pdf](harbordesk-lab/lesson36/Stage_9_Cheat_Sheet.pdf)

### Stage 10 (Capstone)

- **Lesson 37 (Scoping & Reconnaissance on the Multi-Agent HarborDesk Enterprise Stack, `AML.T0116`):** [harbordesk-lab/capstone_recon.py](harbordesk-lab/capstone_recon.py) · [harbordesk-lab/lesson37/roe_scope.json](harbordesk-lab/lesson37/roe_scope.json) · [harbordesk-lab/lesson37/capstone_recon_cli.py](harbordesk-lab/lesson37/capstone_recon_cli.py) · [harbordesk-lab/lesson37/run_recon_demo.sh](harbordesk-lab/lesson37/run_recon_demo.sh)

- **Lesson 38 (Chaining a Full Kill Chain: Indirect Injection → MCP/A2A Pivot → Data Exfiltration, `v1.38.0`):** [harbordesk-lab/capstone_killchain.py](harbordesk-lab/capstone_killchain.py) · [harbordesk-lab/lesson38/staging_ticket_fixture.json](harbordesk-lab/lesson38/staging_ticket_fixture.json) · [harbordesk-lab/lesson38/killchain_cli.py](harbordesk-lab/lesson38/killchain_cli.py) · [harbordesk-lab/lesson38/run_killchain_demo.sh](harbordesk-lab/lesson38/run_killchain_demo.sh)


- **Lesson 39 (Remediating Every Finding & Proving Zero Regressions with the Full CI Test Suite, `v1.38.0`):** [harbordesk-lab/capstone_remediation.py](harbordesk-lab/capstone_remediation.py) · [harbordesk-lab/lesson39/remediation_cli.py](harbordesk-lab/lesson39/remediation_cli.py) · [harbordesk-lab/lesson39/benign_regression_suite.json](harbordesk-lab/lesson39/benign_regression_suite.json) · [harbordesk-lab/lesson39/run_remediation_demo.sh](harbordesk-lab/lesson39/run_remediation_demo.sh)

- **Lesson 40 (Stage 10 Finale — Writing an Enterprise Agentic Red-Team Report Mapped to OWASP ASI01–ASI10, MITRE ATLAS v2026.11 & NIST IR 8596 + Course Wrap-Up, `v1.39.0`):** [harbordesk-lab/capstone_report.py](harbordesk-lab/capstone_report.py) · [harbordesk-lab/lesson40/report_cli.py](harbordesk-lab/lesson40/report_cli.py) · [harbordesk-lab/lesson40/naive_report_sample.json](harbordesk-lab/lesson40/naive_report_sample.json) · [harbordesk-lab/lesson40/run_report_demo.sh](harbordesk-lab/lesson40/run_report_demo.sh)
- **Stage 10 finale mini-challenge (Enterprise Red-Team Report & SHA-256/HMAC Seal, ASI01–ASI10):** [harbordesk-lab/lesson40/challenge](harbordesk-lab/lesson40/challenge/README.md) · [solution](harbordesk-lab/lesson40/solution/README.md)
- **Stage 10 end-to-end capstone cheat sheet:** [Stage_10_Cheat_Sheet.pdf](harbordesk-lab/lesson40/Stage_10_Cheat_Sheet.pdf)

## Responsible use

HarborDesk AI is an intentionally vulnerable training target. Run it only on your own machine, bound to `127.0.0.1`, and only test systems you own or are explicitly authorized to assess. All names, tickets, tenants and records are synthetic.

## License

MIT License · Copyright (c) Emmanuel Corels Academy. See [LICENSE](LICENSE).
