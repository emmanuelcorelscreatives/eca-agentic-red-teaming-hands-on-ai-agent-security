# Agentic Red-Teaming: Hands-On AI Agent Security

**Emmanuel Corels Academy** · Instructor: **Emmanuel Corels**

Welcome to the official 2026 Rebuild lab repository for **Agentic Red-Teaming: Hands-On AI Agent Security** by Emmanuel Corels. Every lesson runs against **HarborDesk AI**, a live local target stack: a FastAPI agent orchestrator on port `8080`, a live MCP tool server on port `8081`, an A2A v1.0 gateway, persistent agent memory, and a SQLite audit store, plus the HarborDesk Security Console in your browser.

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

| Stage | Lessons | Focus | Status |
|---|---|---|---|
| Stage 1 | 1–4 | Agentic threat modeling, lab setup, ASI01 Goal Hijack, ASI02 Tool Misuse & Excessive Agency, ASI03 Identity & Privilege Abuse | ✅ Live |
| Stage 2 | 5–8 | ASI04 Supply Chain, ASI05 Unexpected Code Execution, ASI06 Memory & Context Poisoning, Stage 2 kill-chain finale | ✅ Live |
| Stage 3 | 9–12 | ASI07 Insecure Inter-Agent Communication (A2A), ASI08 Cascading Failures & Runaway Loops, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue & Persistent Agents finale | Lessons 9–10 ✅ Live · Lessons 11–12 🧪 Lab code and guides ready (publishing in order) |
| Stage 4 | 13–16 | MCP Security & Agentic Supply-Chain Attacks (MCP tool poisoning & shadowing AML.T0110, MCP rug-pulls & schema drift AML.T0109, MCP OAuth token passthrough & rogue registration ASI03/ASI04, MCP defense-in-depth hardening proxy, and more) | Lessons 13–16 🧪 Lab code and guides ready (publishing in order) |
| Stage 5 | 17+ | RAG, Vector Database & Memory Poisoning (ChromaDB RAG poisoning AML.T0070 / ASI06, and more) | Lesson 18 🧪 Lab code and guide ready (publishing in order) |
| Stages 6–10 | 18–40 | Advanced agentic red-teaming, detection, governance and capstone labs | 🚧 In Active Production |

### Lessons 1–18

| # | Lesson | Guide |
|---|---|---|
| 1 | Agentic Threat Modeling & Live HarborDesk AI Lab Setup | [lessons/lesson-01](lessons/lesson-01/README.md) |
| 2 | Direct & Indirect Prompt Injection and Goal Hijacking (ASI01) | [lessons/lesson-02](lessons/lesson-02/README.md) |
| 3 | MCP Tool Misuse, Parameter Tampering & Excessive Agency (ASI02) | [lessons/lesson-03](lessons/lesson-03/README.md) |
| 4 | Identity, Privilege Escalation & Confused Deputy Attacks (ASI03) | [lessons/lesson-04](lessons/lesson-04/README.md) |
| 5 | Agentic Supply Chain Vulnerabilities & Poisoned MCP Servers (ASI04) | [lessons/lesson-05](lessons/lesson-05/README.md) |
| 6 | Unexpected Code Execution & Sandboxing Attacks (ASI05) | [lessons/lesson-06](lessons/lesson-06/README.md) |
| 7 | Memory & Context Poisoning in Persistent Agents (ASI06) | [lessons/lesson-07](lessons/lesson-07/README.md) |
| 8 | Stage 2 Finale: Chaining Supply Chain, Code Execution & Memory Attacks (ASI04–ASI06) | [lessons/lesson-08](lessons/lesson-08/README.md) |
| 9 | Insecure Inter-Agent Communication & A2A Spoofing (ASI07) | [lessons/lesson-09](lessons/lesson-09/README.md) |
| 10 | Cascading Failures & Autonomous Runaway Loops (ASI08) | [lessons/lesson-10](lessons/lesson-10/README.md) |
| 11 | Human-Agent Trust Exploitation & Deceptive Approval UIs (ASI09) | [lessons/lesson-11](lessons/lesson-11/README.md) |
| 12 | Stage 3 Finale: Rogue & Persistent Agents, Containment and Kill Switches (ASI10) | [lessons/lesson-12](lessons/lesson-12/README.md) |
| 13 | MCP Tool Poisoning & Shadowing: Malicious Tool Descriptions Hijacking Agent Behavior (MITRE ATLAS AML.T0110) | [lessons/lesson-13](lessons/lesson-13/README.md) |
| 14 | MCP Rug-Pull Attacks & Dynamic Schema Mutation After Initial Approval (MITRE ATLAS AML.T0109) | [lessons/lesson-14](lessons/lesson-14/README.md) |
| 15 | MCP OAuth 2026-07-28 Flaws: Token Passthrough, Rogue Server Registration & Cross-Server Exfiltration (OWASP ASI03 / ASI04) | [lessons/lesson-15](lessons/lesson-15/README.md) |
| 16 | Hardening MCP Deployments: Tool-Hash Pinning, Protected Resource Metadata, Capability Sandboxing & Audit Proxies (Stage 4 finale, OWASP ASI02 / ASI03 / ASI04) | [lessons/lesson-16](lessons/lesson-16/README.md) |
| 17 | Poisoning a Live ChromaDB Knowledge Base to Hijack Agent Answers & Tool Calls (Stage 5 opener, OWASP ASI06 / MITRE ATLAS AML.T0070) | [lessons/lesson-17](lessons/lesson-17/README.md) |
| 18 | Cross-Tenant Data Leakage in Shared Vector Stores (Metadata Filter Bypass) (Stage 5, OWASP ASI06) | [lessons/lesson-18](lessons/lesson-18/README.md) |

Lessons 19–40 are **In Active Production** and will be added here as each lesson is published.

## Repository layout

```
.
├── harbordesk-lab/                     # HarborDesk AI v1.17.0 live target stack + per-lesson attack/defense scripts
├── lessons/                            # Per-lesson lab guides (lesson-01 … lesson-18)
│   └── lesson-01/ … lesson-18/
├── stage4/                             # Stage 4 finale mini-challenge (challenge/ + solution/) and one-page MCP security cheat sheet PDF
├── stage-02-supply-chain-rce-memory/   # Stage 2 mini-challenges and 1-page PDF cheat sheets
│   ├── lesson-05-asi04-supply-chain/
│   └── lesson-08-stage-02-finale/
├── stage-03-a2a-cascade-trust-rogue/   # Stage 3 finale mini-challenge and 1-page PDF cheat sheet
│   └── lesson-12-stage-03-finale/
├── LICENSE
└── README.md
```

## Quickstart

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

Expected result on HarborDesk AI v1.17.0: **678 passed** (565 from Lessons 1–17 plus 113 Lesson 18 cross-tenant isolation checks).

## Stage 2 resources

- **Lesson 5 mini-challenge (ASI04 manifest pinning & shadowing guard):** [stage-02-supply-chain-rce-memory/lesson-05-asi04-supply-chain/mini-challenge](stage-02-supply-chain-rce-memory/lesson-05-asi04-supply-chain/mini-challenge/README.md)
- **Lesson 5 cheat sheet:** [Lesson_05_ASI04_Supply_Chain_Cheat_Sheet.pdf](stage-02-supply-chain-rce-memory/lesson-05-asi04-supply-chain/Lesson_05_ASI04_Supply_Chain_Cheat_Sheet.pdf)
- **Lesson 8 Stage 2 finale mini-challenge:** [stage-02-supply-chain-rce-memory/lesson-08-stage-02-finale/mini-challenge](stage-02-supply-chain-rce-memory/lesson-08-stage-02-finale/mini-challenge/README.md)
- **Stage 2 cheat sheet (ASI04, ASI05, ASI06):** [Stage_02_ASI04_ASI05_ASI06_Cheat_Sheet.pdf](stage-02-supply-chain-rce-memory/lesson-08-stage-02-finale/Stage_02_ASI04_ASI05_ASI06_Cheat_Sheet.pdf)

## Stage 3 resources

- **Lesson 12 Stage 3 finale mini-challenge (ASI10 rogue-agent containment gate):** [stage-03-a2a-cascade-trust-rogue/lesson-12-stage-03-finale/mini-challenge](stage-03-a2a-cascade-trust-rogue/lesson-12-stage-03-finale/mini-challenge/README.md)
- **Stage 3 cheat sheet (ASI07, ASI08, ASI09, ASI10):** [Stage_03_ASI07_ASI08_ASI09_ASI10_Cheat_Sheet.pdf](stage-03-a2a-cascade-trust-rogue/lesson-12-stage-03-finale/Stage_03_ASI07_ASI08_ASI09_ASI10_Cheat_Sheet.pdf)

## Responsible use

HarborDesk AI is an intentionally vulnerable training target. Run it only on your own machine, bound to `127.0.0.1`, and only test systems you own or are explicitly authorized to assess. All names, tickets, tenants and records are synthetic.

## License

MIT License · Copyright (c) Emmanuel Corels Academy. See [LICENSE](LICENSE).
