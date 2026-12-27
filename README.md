# Autonomous IT Incident Resolution (`AegisOps`)

> **Center for Artificial Intelligence & Machine Learning** · Product + Innovation + Applied Research

A controlled multi-agent AI operations console that detects, correlates, investigates, plans, executes (under risk-tiered policy gates), validates, and audits IT incidents — combining the **React 19 + TypeScript + Tailwind v4 AI Studio Console UI** with a **Python FastAPI + Google Gemini + Hybrid RAG + SQLite SHA-256 Audit Backend**.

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

## Quick Start

```powershell
# 1. Build Frontend
cd frontend
npm install
npm run build
cd ..

# 2. Setup Python Backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env   # Optionally set GEMINI_API_KEY

# 3. Provision Initial Administrator (no default credentials exist)
python -m backend.app.scripts.create_admin

# 4. Run Full-Stack Server (UI + API on port 8000)
uvicorn backend.app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser (or run `npm run dev` inside `frontend/` for Vite HMR on port `3000` proxied to FastAPI on `8000`).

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

