# Autonomous IT Incident Resolution (`AegisOps`)

> **Center for Artificial Intelligence & Machine Learning (CAIML)** · Product + Innovation + Applied Research · Phase-1 Complete

**AegisOps** is a controlled, auditable multi-agent AI operations platform that ingests infrastructure alerts and incident tickets, performs deterministic triage across classification, severity/priority assessment, deduplication, and topology/cascade correlation (`Agent 01 v0.7.0`), retrieves approved runbooks via hybrid BM25 + vector RAG, generates structured root-cause analysis (RCA) and remediation plans with Google Gemini (`gemini-3.5-flash-lite` + deterministic offline fallback), enforces server-side risk-tiered human approval gates (`PolicyEngine v2.4-strict`), executes safe remediation against isolated sandbox targets with post-action SLO health validation and automatic rollback, and records every state change in a tamper-evident **SHA-256 hash-chained SQLite audit ledger**.

## Key Features

- **Two-Agent Diagnostic Workflow (Phase 1):** One-click **Run AI Analysis** on any incident runs **Agent 01** (`triage_correlation` v`0.7.0`) followed sequentially by **Agent 02** (`root_cause_analysis` v`0.1.0`) with strict failure isolation and persistence across page refreshes.
- **Optional AI-Assisted Triage (Step 1.7):** Disabled by default (`TRIAGE_AI_ENABLED=false`). When enabled with `GEMINI_API_KEY`, uses Google Gemini (`google-genai`) for advisory summaries, classifications, severities, cross-incident hypotheses, and investigation suggestions — protected by secret redaction, prompt-injection neutralization, strict Pydantic validation, deterministic safety-rule precedence, and automatic fallback.
- **Rule-Based Root Cause Analysis (Agent 02):** Deterministic, case-insensitive, word-boundary-safe rules covering CPU, Memory, Disk/Storage, Database, Network, DNS, Application/Service, Authentication, and honest Unknown fallback (`insufficient evidence`, `low` heuristic confidence).
- **Enterprise Auth & RBAC:** Four roles (`ADMIN`, `OPERATOR`, `ANALYST`, `VIEWER`) with Argon2id password hashing, in-memory JWT access tokens, rotating HttpOnly refresh cookies, CSRF protection, and role-based sanitization (`VIEWER` sees a curated read-only analysis summary with raw payloads hidden).
- **Risk-Tiered Policy Gates & Immutable Audit Trail:** Legacy console pipeline enforces policy checks (`v2.4-strict`) with human approval for high-risk actions and records events in an append-only SQLite SHA-256 hash-chained audit ledger (`prev_hash` → `event_hash`).
- **Offline-First & Testable:** Automated suites run completely offline using mocked providers (`MockTriageAIProvider`) with zero paid API dependency.

## Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| **Frontend** | React 19, TypeScript 5.8, Vite 8 | SPA console with hash routing & HMR dev proxy (`/api` → `:8000`) |
| **UI & Charts** | Tailwind CSS v4, Lucide Icons, Motion, Recharts | Dark-mode AI Studio Console UI, status badges, and trend charts |
| **Backend API** | Python, FastAPI, Uvicorn, Pydantic v2, pydantic-settings | Async-ready REST API, strict schema validation, typed configuration |
| **Agent Framework** | `BaseAgent`, `AgentRegistry`, `AgentExecutionService`, `TwoAgentAnalysisService` | Shared lifecycle tracking, health checks, timeout handling, sequential orchestration |
| **AI Integration** | `google-genai` (Gemini, optional) | Step 1.7 AI-assisted triage & legacy RAG/summary support with offline fallback |
| **RAG & Grounding** | Hybrid BM25/TF-IDF + optional `gemini-embedding-001` | Runbook, historical ticket, and system doc retrieval |
| **Database** | SQLite (`agent_executions`, `incidents`, `audit_events`, `users`, sessions) | Persistent incident state, execution history, and SHA-256 chained audit log |
| **Security** | Argon2id (`argon2-cffi`), PyJWT (`HS256`), CSRF cookies, rate limiting | Enterprise auth, RBAC, secret redaction, prompt-injection defense |
| **Testing** | pytest, HTTPX (`TestClient`) | Unit, integration, orchestration, security, and offline AI mock tests |

## Architecture

- **Frontend (`frontend/`):** React 19 + TypeScript + Vite + Tailwind CSS v4 console (`#/incidents`, `#/incidents/:id`, `#/agents`, `#/approvals`, `#/audit-trail`, `#/knowledge-base`, `#/simulator`, `#/evaluation`, `#/users`).
- **Shared Agent Foundation (`agents/core/`, `agents/services/`, `agents/repositories/`):** Standardized contracts (`AgentInput`, `AgentOutput`, `AgentMetadata`, `AgentHealthReport`), thread-safe registry, timeout-bounded executor, and SQLite execution persistence.
- **Agent 01 (`agents/triage/`):** Normalization, classification, severity/priority assessment, deduplication, correlation, and optional Step 1.7 AI-assisted triage (`agents/triage/ai/`).
- **Agent 02 (`agents/rca/`):** Deterministic rule-based diagnostic reasoning consuming actual incident fields and validated Agent 01 output.
- **Legacy Multi-Agent Console (`backend/app/services/`):** Orchestrator, Hybrid RAG, PolicyEngine (`v2.4-strict`), sandbox/demo remediation, and SHA-256 audit ledger.

```mermaid
flowchart LR
    UI["React 19 Console<br/>(Run AI Analysis)"] -->|JWT + CSRF| API["FastAPI Backend<br/>(RBAC: ADMIN / OPERATOR)"]
    API --> ORCH["TwoAgentAnalysisService<br/>(Sequential + Conflict Guard)"]
    ORCH --> A1["Agent 01: triage_correlation v0.7.0<br/>Normalize • Classify • Assess • Dedup • Correlate"]
    A1 --> AI["Optional Step 1.7 AI Triage<br/>(Sanitize → Gemini JSON → Validate → Fallback)"]
    AI --> H["Hybrid Decision<br/>(Deterministic Safety First)"]
    H -->|Validated Compact Handoff| A2["Agent 02: root_cause_analysis v0.1.0<br/>Rule-Based RCA + Heuristic Confidence"]
    A1 --> DB[("SQLite<br/>agent_executions & audit_events")]
    A2 --> DB
    DB -->|GET /analysis<br/>Role-Sanitized for VIEWER| UI
```

## Demo Output (Verified Phase 1 Scenarios)

Actual verified results from manual UI testing against the live backend (`INC-2048` through `INC-2051`):

| Scenario | Incident | Agent 01 Classification | AI-Assisted Triage (Step 1.7) | Agent 02 Category & Confidence | Probable Root Cause |
|---|---|---|---|---|---|
| **A — Database** | `INC-2048` — *Production database connection failure* | `Unknown — Insufficient Evidence` *(deterministic preserved)* | **Live Gemini (`gemini-3.5-flash-lite`, ~5.9s):** `DATABASE` (80% est.), `HIGH` (85% est.), cross-incident hypothesis citing `INC-2049`, `Human review recommended` | `database` · **`low`** *(heuristic)* | Database availability, connection pool, or connectivity issue |
| **B — High CPU** | `INC-2049` — *Production server high CPU utilization* | `Compute — High CPU` | `AI disabled` *(offline mode verified)* | `cpu` · **`high`** *(heuristic — 3 title indicators + Agent 01 `COMPUTE / HIGH_CPU` agreement)* | Resource-intensive workload or runaway process |
| **C — Disk** | `INC-2050` — *Application server disk space exhausted* | `Unknown — Insufficient Evidence` | `AI disabled` *(offline mode verified)* | `disk` · **`medium`** *(heuristic — `"disk space exhausted"` match)* | Storage exhaustion, potentially caused by log or data growth |
| **D — Unknown** | `INC-2051` — *Unexpected application behavior* | `Unknown — Unrecognized Incident` | `AI disabled` *(offline mode verified)* | `unknown` · **`low`** *(heuristic — safe fallback, no fabrication)* | Insufficient evidence to determine a specific probable root cause |

Additional verified behaviors:
- **Failure Isolation:** When Agent 01 fails, Agent 02 stays `Not executed` and **Retry AI Analysis** is offered; when Agent 02 fails, Agent 01 results are preserved (`207 partial_failure`).
- **Persistence:** Reloading (`F5`) restores exact Agent 01, AI Triage, and Agent 02 results from `GET /api/incidents/{incident_id}/analysis`.
- **RBAC:** `VIEWER` accounts cannot trigger analysis (**Run AI Analysis** disabled, API returns `403`) and see a curated read-only summary with raw execution payloads hidden.

---

## Table of Contents

1. [Project Architecture & Modules](#1-project-architecture--modules)
2. [Technology Stack](#2-technology-stack)
3. [Repository Structure](#3-repository-structure)
4. [Implemented Features & Console Pages](#4-implemented-features--console-pages)
5. [Multi-Agent Pipeline, RAG & Policy Guardrails](#5-multi-agent-pipeline-rag--policy-guardrails)
6. [Enterprise Security & Cryptographic Audit Ledger](#6-enterprise-security--cryptographic-audit-ledger)
7. [Database Schema (25 Tables)](#7-database-schema-25-tables)
8. [API Endpoint Reference](#8-api-endpoint-reference)
9. [Datasets & Curated Operational Corpus](#9-datasets--curated-operational-corpus)
10. [Quick Start & Environment Configuration](#10-quick-start--environment-configuration)
11. [Step-by-Step Live Demonstration Guide](#11-step-by-step-live-demonstration-guide)
12. [Testing & Verification Summary](#12-testing--verification-summary)
13. [Phase-1 Scope vs. Phase-2 Roadmap](#13-phase-1-scope-vs-phase-2-roadmap)

---

## 1. Project Architecture & Modules

AegisOps follows a four-layer architecture split across four cohesive modules:

```text
+-------------------------------------------------------------------------+
| PRESENTATION LAYER (React 19 + TypeScript + Vite 8 + Tailwind v4)       |
| Dashboard, Incidents, Approvals, Knowledge Base, Agents, Simulator,     |
| Evaluation, Audit Trail, RBAC Admin (18 pages, Ctrl/Cmd+K Global Search)|
+-----------------------------------+-------------------------------------+
                                    | REST JSON + Server-Sent Events (SSE)
                                    v
+-----------------------------------+-------------------------------------+
| APPLICATION & GOVERNANCE LAYER (FastAPI + PolicyEngine v2.4-strict)     |
| Argon2id/JWT RBAC (4 roles), CSRF & Rate Limiting, HMAC Webhooks,       |
| ExecutionMode Isolation (DEMO / SANDBOX), Human Approval Gates          |
+-----------------------------------+-------------------------------------+
                                    |
                                    v
+-----------------------------------+-------------------------------------+
| AI, RAG & ORCHESTRATION LAYER                                           |
| Agent 01 (TriageCorrelationAgent v0.7.0) -> MultiAgentOrchestrator      |
| Hybrid BM25 + Gemini Embedding RAG -> Gemini 3.5 Flash Lite RCA/Planner |
+-----------------------------------+-------------------------------------+
                                    |
                                    v
+-----------------------------------+-------------------------------------+
| DATA & TELEMETRY LAYER                                                  |
| SQLite (25 normalized tables + SHA-256 chain) | Windows OS Probe &      |
| Isolated On-Disk Sandbox Target (backend/sandbox_target/)               |
+-------------------------------------------------------------------------+
```

| Module | Ownership / Focus | Key Implemented Components | Phase |
|---|---|---|---|
| **Module 1: Triage & Dataset** | Alert normalization, classification, assessment, deduplication & correlation | `agents/triage/` (`TriageCorrelationAgent v0.7.0`, 5 adapters, Steps 1.2–1.6), `tests/fixtures/` (`11` JSON datasets/topologies), `seed.py` | Phase-1 |
| **Module 2: AI, RAG & Orchestration** | Grounded RCA, planning & six-stage lifecycle coordination | `MultiAgentOrchestrator`, `KnowledgeBaseRAG` (BM25 + `gemini-embedding-001`), `gemini_client.py` (`gemini-3.5-flash-lite` + offline fallback) | Phase-1 |
| **Module 3: Application & Security** | Web console, authentication, RBAC & policy enforcement | `frontend/` (React 19, 18 pages), `AuthService`, `SessionService`, `UserService`, `PolicyEngine v2.4-strict`, CSRF/rate limiter | Phase-1 |
| **Module 4: Telemetry, Audit & Eval** | Real telemetry, sandbox remediation, rollback & evaluation | `host_telemetry.py` (OS probe + `SandboxTargetManager`), `AuditService` (`prev_hash` → `event_hash`), `evaluation_runs` | Phase-1 |

---

## 2. Technology Stack

| Layer | Technologies & Verified Versions | Purpose |
|---|---|---|
| **Backend Runtime** | Python `3.14.5`, FastAPI, Pydantic v2, Uvicorn | Async REST + SSE streaming, strict schema validation, OpenAPI docs |
| **Frontend Stack** | Node.js `v24.15.0`, React `19.0.1`, TypeScript `5.8.2`, Vite `8.3.0`, Tailwind CSS `4.3.3`, Recharts `3.11.3`, Lucide React, Motion | Flat Graphite high-contrast UI (`#0F1115` / `#2DD4A7`), strict type-checking, telemetry charts |
| **AI & Vector Search** | `google-genai` (`gemini-3.5-flash-lite`, `gemini-embedding-001`) + custom BM25/TF-IDF | Structured JSON RCA/planning, semantic KB retrieval, and deterministic offline fallback |
| **Persistence** | SQLite (`PRAGMA foreign_keys = ON`, idempotent migrations) | Relational operational tables, token families, agent executions, and audit chain |
| **Security** | `argon2-cffi`, `PyJWT` (`HS256`), HMAC-SHA256 | Memory-hard password hashing, short-lived access JWTs, HttpOnly refresh rotation, webhook verification |
| **Testing & Build** | `pytest`, FastAPI `TestClient`, `tsc --noEmit`, `vite build` | Automated unit, concurrency, security, classification, and production bundle verification |

---

## 3. Repository Structure

```text
stitch_autonomous_it_incident_console/
├── agents/                              # Modular Agent Foundation + Agent 01
│   ├── core/                            # BaseAgent, AgentRegistry, contracts, context, exceptions
│   ├── repositories/                    # SQLite execution, fingerprint, correlation, dependency & topology repos
│   ├── services/                        # AgentExecutionService (timeout & concurrency guards)
│   └── triage/                          # Agent 01: TriageCorrelationAgent (v0.7.0, Steps 1.2–1.6)
│       ├── adapters/                    # alertmanager, manual, simulation, webhook, database
│       ├── classification/              # Step 1.3: classifier, feature_extractor, rule_registry, scorer, taxonomy
│       ├── assessment/                  # Step 1.4: severity, priority, impact, urgency & SLA evaluator
│       ├── deduplication/               # Step 1.5: fingerprinting, exact/near duplicate & canonical selector
│       └── correlation/                 # Step 1.6: topology, dependency graph, cascade & root-cause ranking
├── backend/
│   ├── app/
│   │   ├── api/                         # auth_routes.py, user_routes.py, agent_routes.py, routes.py
│   │   ├── db/                          # schema.sql (25 tables), migrations/ (v1–v9), seed.py, database.py
│   │   ├── models/                      # Pydantic schemas for API requests & responses
│   │   ├── scripts/                     # create_admin.py interactive CLI provisioning
│   │   ├── security/                    # jwt_manager, rbac, csrf, rate_limiter, webhook_auth, headers
│   │   └── services/                    # orchestrator, rag, policy, tools, audit, host_telemetry, auth/session/user/email
│   └── sandbox_target/                  # Isolated safe on-disk log archives & snapshots for SANDBOX mode
├── frontend/
│   └── src/
│       ├── api/                         # apiClient.ts (in-memory JWT + coordinated refresh/CSRF)
│       ├── pages/                       # 18 React pages (Dashboard, Incidents, Approvals, Audit, KB, Agents, Sim, Eval, Auth/Admin)
│       └── components/                  # Layout, TopBar, GlobalSearch (Cmd/Ctrl+K), NotificationDrawer, ProtectedRoute
├── tests/
│   ├── fixtures/                        # 11 JSON dev/eval & topology fixtures (classification, assessment, dedup, correlation)
│   └── test_*.py                        # 24 automated pytest test suites (230 checks)
├── reports/                             # Generated REVA Phase-1 report outputs
├── .env.example                         # Documented environment template
├── Dockerfile                           # Container build definition
├── pyproject.toml                       # Python project configuration
└── requirements.txt                     # Python dependencies
```

---

## 4. Implemented Features & Console Pages

The React 19 UI under `frontend/src/pages/` serves **18 full routes** paired with top-bar global search (`⌘K` / `Ctrl+K`), real-time notifications, execution mode switching (`DEMO` / `SANDBOX`), and a Gemini API key status indicator:

- **Public & Account Recovery Pages:** `LandingPage.tsx`, `LoginPage.tsx`, `ForgotPasswordPage.tsx`, `ResetPasswordPage.tsx`, `UnauthorizedPage.tsx`
- **Core Operational Console:**
  - `DashboardPage.tsx` (`#/dashboard`): Open incidents, auto-resolved KPIs, awaiting approvals, average TTR, live incident feed, risk breakdown, live Windows Host OS CPU/RAM/disk telemetry, and **Sandbox Fault Injection (`disk-full` → 12 real log archives)** / Reset controls.
  - `IncidentsPage.tsx` (`#/incidents`): Table and Kanban board views filtered by severity, status, and time bucket (`24h` / `7d` / `30d`), plus manual incident intake form (`/api/incidents/ingest`).
  - `IncidentDetailPage.tsx` (`#/incidents/:id`): Execution timeline, evidence logs & telemetry, ranked RCA hypotheses, RAG-matched runbooks, policy-tagged `remediation_steps`, inline Approve/Reject/Escalate/Rollback buttons, and Gemini markdown executive summary.
  - `ApprovalQueuePage.tsx` (`#/approvals`): High-impact action sign-off queue displaying rationale, expected impact, rollback plan, and audit decision notes (`OPERATOR` / `ADMIN` only).
  - `KnowledgeBasePage.tsx` (`#/kb`): Hybrid BM25 + embedding search over Runbooks, Historical Tickets, and System Docs (`9` seeded documents) plus live document indexing (`POST /api/kb`).
  - `AgentsPage.tsx` (`#/agents`): Agent fleet health (`6` operational profiles), tool permission scopes, live `Agent 01` classification execution trigger (`POST /api/agents/triage_correlation/execute`), and execution logs.
  - `SimulatorPage.tsx` (`#/simulator`): Interactive scenario generator with real-time **SSE streaming** (`/api/simulator/stream/{sim_id}`), configurable human approval gate, and optional validation-failure trigger to demonstrate **automatic snapshot rollback**.
  - `EvaluationPage.tsx` (`#/evaluation`): Triage accuracy, TTR comparisons (manual vs. agentic), remediation rate, unsafe-action prevention counts, and scenario benchmark table (`8` evaluation runs).
  - `AuditTrailPage.tsx` (`#/audit-trail`): Tamper-evident audit ledger with one-click SHA-256 chain integrity verification (`GET /api/audit/verify`) and CSV export (`GET /api/audit/export.csv`).
- **Authenticated Account & Admin Pages:** `ProfilePage.tsx`, `SessionsPage.tsx`, `ChangePasswordPage.tsx`, `UserManagementPage.tsx` (`ADMIN`-only user creation, role updates, activation/deactivation, session revocation, and password-reset initiation).

---

## 5. Multi-Agent Pipeline, RAG & Policy Guardrails

### Six-Stage Orchestrated Lifecycle
1. **Triage & Correlation (`Agent 01 — v0.7.0`):** `TriageCorrelationAgent` (`agents/triage/agent.py`) runs an integrated deterministic pipeline across Steps 1.1–1.6.1:
   - *Normalization & Validation (Steps 1.1–1.2):* Validates nesting depth and payload bytes (`65,536` max) and normalizes inputs across `alertmanager`, `manual`, `simulation`, `webhook`, and `database` adapters.
   - *Classification (Step 1.3):* Extracts signals and computes weighted rule scores across incident categories (`STORAGE`, `CPU`, `MEMORY`, `POD_CRASH`, `TLS`, `DEPLOYMENT`, `NETWORK`, etc.) with explainable evidence.
   - *Severity & Priority Assessment (Step 1.4):* Evaluates impact, urgency, criticality, and SLA thresholds (`agents/triage/assessment/`).
   - *Deduplication (Step 1.5):* Generates multi-tier fingerprints (`incident_fingerprints`) and similarity scores to detect exact/near duplicates (`agents/triage/deduplication/`).
   - *Topology & Cascade Correlation (Step 1.6 / 1.6.1):* Analyzes `service_dependencies` and `infrastructure_relationships` graphs, temporal decay, and recent change events to rank preliminary root-cause candidates and group related incidents (`agents/triage/correlation/`).
2. **Investigation & Hybrid RAG:** `MonitoringTool` captures telemetry/log evidence while `KnowledgeBaseRAG.search()` ranks matching runbooks using **BM25 + optional `gemini-embedding-001` cosine similarity**.
3. **RCA & Remediation Planning:** `gemini-3.5-flash-lite` (with automatic deterministic offline fallback when unconfigured) produces ranked root-cause hypotheses and multi-step plans strictly constrained to **`executor`-permitted tools** (`commit 3b14759`).
4. **Policy Enforcement (`PolicyEngine v2.4-strict`):** Every tool call is validated against `TOOL_POLICY_CATALOG`:
   - **Low Risk (Read-only & safe scaling/flushes):** `correlate_alerts`, `score_risk`, `query_logs`, `search_kb`, `inspect_host_volume`, `fs_snapshot_readonly`, `health_probe`, `slo_verify`, `k8s_scale`, `coredns_flush`, `redis_resync` → auto-approved under policy.
   - **Medium Risk:** `ansible_acl_patch`, `k8s_pod_drain` (auto-approved under policy); `k8s_tls_hot_reload` (requires human approval).
   - **High Risk (Always Human-Gated outside isolated test mode):** `ssh_purge_and_reload`, `k8s_rollout_restart`, `k8s_rollout_undo` → blocked from bypass and routed to `approvals`.
5. **Sandboxed Execution & Snapshot Capture:** `AutomationTool.capture_snapshot()` saves pre-change state (`backend/sandbox_target/backups/`) before executing approved tools under a cooperative `15.0s` (`30.0s` agent foundation) timeout guard.
6. **Validation & Automatic Rollback:** SLO probes verify service recovery; if validation fails, `rollback_service()` automatically restores the snapshot, sets status to `Rolled Back`, and raises an on-call notification.

---

## 6. Enterprise Security & Cryptographic Audit Ledger

- **Authentication & Passwords:** `argon2-cffi` (`time_cost=3`, `memory_cost=65536`, `parallelism=4`, `min_password_length=15`) with dummy-hash verification timing mitigation for unknown emails.
- **Session & Token Protection:** Short-lived **HS256 JWT** access tokens (`15m`, held in React memory — never `localStorage`), **HttpOnly** rotating refresh tokens (`7d`) with cross-worker inflight locks (`auth_refresh_inflight`) and family revocation on token reuse.
- **RBAC (`4` Roles):** `ADMIN` (full governance + user management + mode/key controls), `OPERATOR` (incident ingestion, approvals, rollbacks, KB writes, simulator), `ANALYST` (read + KB search + evaluation), `VIEWER` (read-only console access).
- **Brute-Force, CSRF & Rate Limits:** Lockout after `5` failed login attempts for `15 minutes`, Origin/Referer validation (`AUTH_ALLOWED_ORIGINS`), sliding-window IP rate limiting, security response headers, and `HTTPBearer` OpenAPI integration.
- **Webhook Security:** `HMAC-SHA256` signature validation (`X-Aegis-Signature`) on `/api/webhooks/alertmanager` plus lease-based duplicate ingestion prevention (`ingestion_idempotency`).
- **Cryptographic Audit Chain:** `AuditService.record_event()` strips `_SENSITIVE_AUDIT_KEYS` (`password`, `token`, `api_key`, `secret`, etc.) and computes canonical SHA-256 hashes linking `prev_hash` → `event_hash` inside serialized SQLite `BEGIN IMMEDIATE` transactions.

---

## 7. Database Schema (25 Tables)

Configured in `backend/app/db/schema.sql` with `PRAGMA foreign_keys = ON` and 9 versioned migrations (`backend/app/db/migrations/`):

| Domain | Tables (`25` Total) | Key Integrity Rules |
|---|---|---|
| **Auth & RBAC** | `users`, `auth_sessions`, `auth_token_history`, `auth_refresh_inflight`, `password_reset_tokens` | `auth_sessions.user_id` → `users(id) ON DELETE CASCADE`; token-family reuse tracking |
| **Incident Operations** | `incidents`, `timeline_events`, `hypotheses`, `remediation_steps`, `approvals`, `incident_transitions` | Sub-records cascade on `incidents(id) ON DELETE CASCADE`; transitions trace every state jump |
| **Modular Agents & Triage** | `agents`, `agent_executions`, `incident_fingerprints`, `service_dependencies`, `infrastructure_relationships` | `agent_executions.incident_id` → `incidents(id) ON DELETE RESTRICT`; unique fingerprint & topology graph indexes |
| **Knowledge & Telemetry** | `kb_documents`, `service_telemetry`, `simulation_runs`, `evaluation_runs`, `notifications` | Stores BM25 docs + JSON embeddings, live/simulated telemetry snapshots, and KPI runs |
| **Audit & Idempotency** | `audit_events`, `webhook_deliveries`, `ingestion_idempotency`, `schema_migrations` | Monotonic `seq`, `prev_hash` / `event_hash` chain, and versioned non-destructive migrations (`v1–v9`) |

---

## 8. API Endpoint Reference

| Router / Prefix | Key Endpoints | Auth / Role Scope |
|---|---|---|
| **Auth (`/api/auth`)** | `GET /capabilities`, `POST /login`, `POST /refresh`, `POST /logout`, `POST /logout-all`, `GET /me`, `POST /change-password`, `POST /forgot-password`, `POST /reset-password`, `GET /sessions`, `DELETE /sessions/{session_id}` | Public login/reset; authenticated session endpoints |
| **Users (`/api`)** | `GET/PATCH /profile`, `GET/POST /users`, `GET/PATCH /users/{user_id}`, `POST /users/{id}/activate\|deactivate\|revoke-sessions\|initiate-password-reset` | Authenticated profile; `ADMIN` for `/users*` |
| **Agents (`/api/agents`)** | `GET /executions`, `GET /executions/{execution_id}`, `GET /{agent_id}`, `POST /{agent_id}/execute` | `ANALYST+` / `OPERATOR+` execution |
| **Core Ops (`/api`)** | `GET /health`, `GET /bootstrap`, `POST /reset`, `GET /search`, `GET /dashboard`, `GET /telemetry` | Authenticated console read/admin reset |
| **Incidents & Approvals (`/api`)** | `GET /incidents`, `POST /incidents/ingest`, `GET /incidents/{id}`, `POST /incidents/{id}/decide`, `POST /incidents/{id}/escalate`, `POST /incidents/{id}/rollback`, `GET /incidents/{id}/summary`, `GET /approvals`, `POST /approvals/{id}/decide` | `OPERATOR` / `ADMIN` for mutations & gates |
| **KB, Sim & Eval (`/api`)** | `GET/POST /kb`, `GET /kb/{doc_id}`, `POST /simulator/run`, `GET /simulator/stream/{sim_id}`, `GET /evaluation`, `POST /evaluation/run` | Authenticated read; `OPERATOR+` mutations |
| **Audit, Telemetry & Webhooks (`/api`)** | `GET /audit`, `GET /audit/verify`, `GET /audit/export.csv`, `GET /host/metrics`, `GET /sandbox/status`, `POST /sandbox/fault`, `POST /sandbox/reset`, `POST /webhooks/alertmanager`, `GET /system/status`, `POST /system/execution-mode`, `POST /system/gemini-key` | HMAC webhook auth; `ADMIN` for system config; `OPERATOR+` for sandbox fault injection |

---

## 9. Datasets & Curated Operational Corpus

- **`tests/fixtures/` (`11` JSON datasets & topology fixtures):**
  - `classification_dev_dataset.json` & `classification_eval_dataset.json`: Deterministic category classification corpora (`14` dev + `25` eval cases).
  - `assessment_dev_dataset.json` & `assessment_eval_dataset.json`: Severity, priority, urgency, and SLA evaluation corpora.
  - `deduplication_dev_dataset.json` & `deduplication_eval_dataset.json`: Duplicate fingerprinting and canonical incident selection datasets.
  - `correlation_dev_dataset.json`, `correlation_eval_dataset.json`, `correlation_v2_eval_dataset.json`, `correlation_topology_fixtures.json`, & `correlation_v2_topology.json`: Multi-service cascade and topology correlation fixtures.
- **`backend/app/db/seed.py`:** Populates `16` realistic incidents (`INC-2041`..`INC-2014`), `9` Knowledge Base documents (`RB-104`, etc.), `6` agent profiles, `7` service telemetry baselines, and `8` evaluation benchmark records.
- **Runtime Host & Sandbox Data:** Real host CPU/RAM/disk metrics collected via `ctypes` / `shutil.disk_usage` (`backend/app/services/host_telemetry.py`) alongside dynamically created `app-rotated.log.*` archives inside `backend/sandbox_target/`.

---

## 10. Quick Start & Environment Configuration

### Prerequisites
- Python `3.11+` (verified on Python `3.14.5`)
- Node.js `20+` and npm (verified on Node `v24.15.0`, npm `11.16.0`)

### Setup & Launch (Windows PowerShell)

```powershell
# 1. Install and build the React 19 frontend
cd frontend
npm install
npm run build
cd ..

# 2. Create Python virtual environment and install dependencies
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt

# 3. Configure environment variables
copy .env.example .env
```

Edit `.env` to set a strong `AUTH_JWT_SECRET` (at least 32 characters) and optionally add `GEMINI_API_KEY` (if blank, AegisOps automatically uses deterministic offline fallback):

```ini
AUTH_JWT_SECRET=replace-with-a-random-64-char-secret
GEMINI_API_KEY=
GEMINI_MODEL=gemini-3.5-flash-lite
EXECUTION_MODE=SANDBOX
POLICY_VERSION=v2.4-strict
```

```powershell
# 4. Provision the initial ADMIN user (interactive CLI — no hardcoded default passwords exist)
python -m backend.app.scripts.create_admin

# 5. Start the full-stack server (serves both FastAPI /api/* and React SPA)
uvicorn backend.app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser. For frontend hot-reload during development, run `npm run dev` inside `frontend/` on port `3000`.

---

## 11. Step-by-Step Live Demonstration Guide

1. **Login & RBAC (`#/login`):** Sign in with your provisioned `ADMIN` account (`create_admin`), then inspect `#/users` and `#/sessions` to demonstrate Argon2id/JWT authentication and active session management.
2. **Switch to `SANDBOX` & Trigger Real Disk Fault (`#/dashboard`):** Toggle execution mode to `SANDBOX`, observe live Host OS CPU/RAM/disk gauges, and trigger a **Sandbox `disk-full` Fault** — creating `12` real rotated log archive files inside `backend/sandbox_target/`.
3. **Run Agent 01 Classification & Investigate (`#/agents`, `#/incidents/:id`):** Execute `triage_correlation` (`Agent 01 v0.7.0`) to observe deterministic `STORAGE` classification with inspectable matched evidence signals, then review Gemini RCA hypotheses and RAG runbook matches (`RB-104`).
4. **Human Approval Gate & Real Purge (`#/approvals`):** Approve the High-Risk `ssh_purge_and_reload` step with an operator note; watch the status transition (`Awaiting Approval → Approved → Executing → Validating → Resolved`) while the `12` sandbox archive files purge to `0` with snapshots preserved.
5. **Auto-Rollback Demo (`#/simulator`):** Trigger a simulation scenario with validation failure enabled to watch real-time SSE progress automatically invoke `rollback_service()` and set status to `Rolled Back`.
6. **Verify Cryptographic Ledger (`#/audit-trail`):** Click **Verify Chain** (`GET /api/audit/verify`) to prove every event hash links cleanly (`prev_hash` → `event_hash`) without tampering, and export CSV (`GET /api/audit/export.csv`).

---

## 12. Testing & Verification Summary

Run the full automated verification suite cleanly after activating `.venv`:

```powershell
# Backend automated unit, security, concurrency, triage & API test suite (24 modules)
.\.venv\Scripts\python.exe -m pytest -q

# Frontend TypeScript check & production Vite build
cd frontend
npm run lint
npm run build
```

**Latest Observed Verification Results:**
- **Backend (`pytest -q`):** **230 passed, 0 failed (`100%` pass rate)** in `79.58s` across all `24` test modules covering `Agent 01` Steps 1.1–1.6.1 (classification, assessment, deduplication, correlation), core API routes, RBAC/security, atomic credential/session handling, concurrency, email TLS, and webhook idempotency.
- **Frontend Lint (`tsc --noEmit`):** Exited `0` (0 type errors).
- **Frontend Build (`vite build`):** Transformed `2,294` modules cleanly in `1.29s`.

---

## 13. Phase-1 Scope vs. Phase-2 Roadmap

Development follows isolated feature branches and PRs merged cleanly to `main` (including PR `#3` `16715f8`, PR `#4` `f849698`, `fix/executor-tool-selection` `7251f55`, PR `#5` `7b6dfe5`, PR `#6` `2c7415e`, and PR `#7` `a1dccec`).

### Authentication & Initial Administrator Setup
- All operational endpoints require enterprise authentication (`ADMIN`, `OPERATOR`, `ANALYST`, `VIEWER`), using **Argon2id** password hashing (minimum 15 characters), short-lived **JWT** access tokens kept in memory, and rotating **HttpOnly** refresh sessions backed by SQLite.
- Before signing in on a fresh database, configure `.env` from `.env.example` (set a strong `AUTH_JWT_SECRET`) and run `python -m backend.app.scripts.create_admin` to interactively create the first `ADMIN` account.
- Public self-registration is disabled. Additional users, roles, and administrator-assisted password resets are managed from `#/users` by an authenticated `ADMIN`.

## Phase 1 Two-Agent Incident Analysis (Agent 01 → Agent 02)

In addition to the legacy multi-agent demo console, AegisOps exposes a persistent, diagnostic-only two-agent analysis workflow on every Incident Detail page (**Run AI Analysis**):

- **Agent 01 — Triage & Correlation Agent (`triage_correlation` v`0.7.0`):**
  - Deterministic ingestion, normalization, classification, severity/priority assessment, deduplication, and correlation (`agents/triage/`).
  - **Step 1.7 AI-Assisted Triage (`agents/triage/ai/`):** Optional, disabled by default (`TRIAGE_AI_ENABLED=false`). When enabled with a valid `GEMINI_API_KEY`, produces strictly validated advisory summaries, classifications, severities, cross-incident hypotheses, and recommendations using `google-genai`, with secret redaction, prompt-injection defense, deterministic safety-rule precedence, and automatic fallback.
- **Agent 02 — Root Cause Analysis Agent (`root_cause_analysis` v`0.1.0`, type `rca`):**
  - Deterministic, case-insensitive, rule-based diagnostics (`agents/rca/`) covering CPU, Memory, Disk/Storage, Database, Network, DNS, Application/Service, Authentication, and safe Unknown fallback.
  - Consumes actual incident fields and validated Agent 01 output via `TwoAgentAnalysisService` (`agents/services/analysis_service.py`), returning probable root cause, **heuristic** confidence (`low`/`medium`/`high`), factual evidence, and manual investigation actions (no autonomous remediation).
- **Persistence & Audit:** Both executions are persisted to the existing `agent_executions` table under a shared `correlation_id` and survive page refreshes.

### Endpoints & RBAC

| Method | Endpoint | Access | Notes |
|---|---|---|---|
| `POST` | `/api/incidents/{incident_id}/analyze` | `ADMIN`, `OPERATOR` | Runs sequential Agent 01 → Agent 02 (`200` completed, `207` partial failure, `502` Agent 01 failure, `503` disabled agent, `409` already running) |
| `GET` | `/api/incidents/{incident_id}/analysis` | Active authenticated users | Returns persisted results (`VIEWER` receives a curated read-only summary with raw payloads hidden) |
| `GET` | `/api/agents` | Active authenticated users | Lists registered agents (`triage_correlation`, `root_cause_analysis`) with live enabled/health status |

### Key Environment Variables

```env
AGENTS_ENABLED=true
TRIAGE_AGENT_ENABLED=true
ROOT_CAUSE_ANALYSIS_ENABLED=true

# Optional Step 1.7 AI-Assisted Triage (reuses GEMINI_API_KEY and GEMINI_MODEL)
TRIAGE_AI_ENABLED=false
TRIAGE_AI_PROVIDER=gemini
TRIAGE_AI_MODEL=
TRIAGE_AI_TIMEOUT_SECONDS=15
TRIAGE_AI_MAX_RETRIES=1
TRIAGE_AI_MIN_CONFIDENCE=0.75
TRIAGE_AI_MAX_CANDIDATES=10
TRIAGE_AI_MAX_CONTEXT_CHARS=12000
TRIAGE_AI_FALLBACK_ENABLED=true
```

### Phase 1 Tests

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_agent_01_ai_triage.py tests/test_agent_02_rca.py -v
```

