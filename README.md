# Autonomous IT Incident Resolution (`AegisOps`)

> **Center for Artificial Intelligence & Machine Learning (CAIML)** · Product + Innovation + Applied Research · Phase-1 Complete

**AegisOps** is a controlled, auditable multi-agent AI operations platform that ingests infrastructure alerts and incident tickets, performs deterministic triage across classification, severity/priority assessment, deduplication, and topology/cascade correlation (`Agent 01 v0.7.0`), retrieves approved runbooks via hybrid BM25 + vector RAG, generates structured root-cause analysis (RCA) and remediation plans with Google Gemini (`gemini-3.5-flash-lite` + deterministic offline fallback), enforces server-side risk-tiered human approval gates (`PolicyEngine v2.4-strict`), executes safe remediation against isolated sandbox targets with post-action SLO health validation and automatic rollback, and records every state change in a tamper-evident **SHA-256 hash-chained SQLite audit ledger**.

- **GitHub Repository:** `https://github.com/RahulNaikMudavath/Autonomous-IT-Incident-Resolution`
- **Current Engineering Status:** **Phase 1 Complete (~75% overall scope)** — Full-stack UI console, enterprise Argon2id/JWT RBAC, 6-stage orchestrator, modular `Agent 01 (v0.7.0)` (`Steps 1.1–1.6.1`), hybrid RAG, real Windows host telemetry + sandbox log target, 25-table SHA-256 audited SQLite schema, and **230 / 230 passing backend tests**.

---

## Table of Contents

1. [Project Architecture & Modules](#1-project-architecture--modules)
2. [Technology Stack](#2-technology-stack)
3. [Repository Structure](#3-repository-structure)
4. [Implemented Features & Console Pages](#4-implemented-features--console-pages)
5. [Multi-Agent Pipeline, RAG & Policy Guardrails](#5-multi-agent-pipeline-rag--policy-guardrails)
6. [Enterprise Security & Cryptographic Audit Ledger](#6-enterprise-security--cryptographic-audit-ledger)
7. [Database Schema (22 Tables)](#7-database-schema-22-tables)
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
3. **Run Agent 01 Classification & Investigate (`#/agents`, `#/incidents/:id`):** Execute `triage_correlation` (`Agent 01 v0.4.0`) to observe deterministic `STORAGE` classification with inspectable matched evidence signals, then review Gemini RCA hypotheses and RAG runbook matches (`RB-104`).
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

- **Completed in Phase 1:** Full React 19 UI (18 pages), FastAPI REST + SSE backend, 25-table SQLite DB across 9 migrations, Argon2id/JWT RBAC, `PolicyEngine v2.4-strict`, hybrid BM25 + Gemini embedding RAG, `Agent 01 v0.7.0` (normalization, classification, severity/priority assessment, deduplication, topology/cascade correlation), real Windows OS telemetry + `SandboxTargetManager` rollback, SHA-256 audit chain, and 230/230 pytest checks.
- **Scoped for Phase 2:**
  1. Refactor Agents 02–06 (`Orchestrator`, `Investigation`, `Planner`, `Executor`, `Validation`) out of `MultiAgentOrchestrator` into standalone `BaseAgent` classes inside `agents/`.
  2. Add a continuous background Prometheus/alert polling daemon with `ingestion_idempotency` deduplication.
  3. Build dynamic live benchmark charts in `EvaluationPage.tsx` across held-out suites.
  4. Add Playwright headless browser E2E automation, frontend route code-splitting, and multi-service `docker-compose.yml` deployment (`LIVE` mutations remain disabled unless explicitly enabled under strict controls).
