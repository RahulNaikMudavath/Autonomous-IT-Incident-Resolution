# Role & Permission Comparison Matrix — AegisOps

This document provides the complete side-by-side comparison of the four role-based access control (**RBAC**) roles implemented in **AegisOps (Autonomous IT Incident Resolution)** across the FastAPI backend, agent execution layer, report exporter, and React 19 frontend.

> **Source of truth:** All permissions below reflect the actual enforcement code in [`backend/app/security/dependencies.py`](backend/app/security/dependencies.py), [`backend/app/api/auth_routes.py`](backend/app/api/auth_routes.py), [`backend/app/api/user_routes.py`](backend/app/api/user_routes.py), [`backend/app/api/agent_routes.py`](backend/app/api/agent_routes.py), [`backend/app/api/routes.py`](backend/app/api/routes.py), [`agents/services/execution_service.py`](agents/services/execution_service.py), [`agents/services/analysis_service.py`](agents/services/analysis_service.py), and [`agents/repositories/execution_repository.py`](agents/repositories/execution_repository.py).

---

## 1. Role Overview

Roles are defined as a strict enum (`ADMIN`, `OPERATOR`, `ANALYST`, `VIEWER`) in the SQLite `users` table ([`backend/app/db/schema.sql`](backend/app/db/schema.sql)), [`backend/app/services/user_service.py`](backend/app/services/user_service.py), and [`frontend/src/types/auth.ts`](frontend/src/types/auth.ts). Default role when creating a user via the API schema (`UserCreateRequest`) is `VIEWER`; the User Management UI modal defaults to `OPERATOR`.

| Role | Primary Persona | Access Summary | Can Trigger AI Agents | Sees Raw Payloads | Can Mutate System / Approve |
|---|---|---|---|---|---|
| **`ADMIN`** | Platform / Security Administrator | Full operational, approval, simulation, configuration, and user-lifecycle control | Yes | Yes | Yes |
| **`OPERATOR`** | On-Call SRE / Incident Responder | Read-all operational visibility plus permission to execute agents and run two-agent AI analysis | Yes | Yes | No *(403 on admin endpoints)* |
| **`ANALYST`** | Security / Diagnostics Analyst | Read-only access across the console, including full unsanitized diagnostic/execution outputs and reports | No | Yes | No *(403 on admin/exec endpoints)* |
| **`VIEWER`** | Stakeholder / Auditor Observer | Read-only access to operational views with **sanitized, curated summaries** for agent executions and AI analysis (raw inputs/outputs & requester emails hidden) | No | No *(sanitized)* | No *(403 on admin/exec endpoints)* |

---

## 2. Feature & Action Comparison Matrix

Legend: **Allow** = permitted · **Sanitized** = permitted with restricted/redacted fields · **Deny** = blocked by backend (`403 Forbidden`) and logged as `AUTH_ACCESS_DENIED` (or `agent_execution_denied`) in the SHA-256 audit trail.

### A. Authentication, Profile & Sessions

| Capability | `ADMIN` | `OPERATOR` | `ANALYST` | `VIEWER` | Backend Guard |
|---|---|---|---|---|---|
| View auth capabilities, login, refresh, logout | Allow | Allow | Allow | Allow | Public / CSRF cookie |
| Request / complete self-service password reset | Allow | Allow | Allow | Allow | Public (rate-limited; requires SMTP for email delivery) |
| View own account (`GET /api/auth/me`) | Allow | Allow | Allow | Allow | `require_authenticated_user` *(allowed even if password change pending)* |
| Change own password / logout all own sessions | Allow | Allow | Allow | Allow | `require_authenticated_user` |
| View & update own profile name (`/api/profile`) | Allow | Allow | Allow | Allow | `require_active_user` |
| List & revoke own active sessions (`/api/auth/sessions`) | Allow | Allow | Allow | Allow | `require_active_user` *(owner-scoped)* |
| Change own email or role | Deny | Deny | Deny | Deny | Admin-only via `PATCH /api/users/{user_id}` |

### B. Dashboard, Search, Incidents & Reports

| Capability | `ADMIN` | `OPERATOR` | `ANALYST` | `VIEWER` | Backend Guard |
|---|---|---|---|---|---|
| Bootstrap state, dashboard KPIs, telemetry, global search | Allow | Allow | Allow | Allow | `require_active_user` |
| Read live host metrics & sandbox status | Allow | Allow | Allow | Allow | `require_active_user` |
| List incidents & view incident detail | Allow | Allow | Allow | Allow | `require_active_user` |
| Mark notifications read (single or all) | Allow | Allow | Allow | Allow | `require_active_user` |
| Export incident summary (`md`, `pdf`, `txt`, `json`) | Allow *(full)* | Allow *(full)* | Allow *(full)* | Sanitized *(curated AI section)* | `require_active_user` + `analysis_service` role sanitization |
| Ingest custom incident (`POST /api/incidents/ingest`) | Allow | Deny | Deny | Deny | `require_admin` |
| Escalate incident (`POST /api/incidents/{id}/escalate`) | Allow | Deny | Deny | Deny | `require_admin` |
| Rollback incident (`POST /api/incidents/{id}/rollback`) | Allow | Deny | Deny | Deny | `require_admin` |

### C. Two-Agent AI Analysis & Shared Agent Framework

| Capability | `ADMIN` | `OPERATOR` | `ANALYST` | `VIEWER` | Backend Guard |
|---|---|---|---|---|---|
| List agents & inspect agent metadata/health | Allow | Allow | Allow | Allow | `require_active_user` |
| List & inspect agent executions (`/api/agents/executions*`) | Allow *(full)* | Allow *(full)* | Allow *(full)* | Sanitized | `require_active_user` + `sanitize_execution_for_role` |
| View two-agent incident analysis (`GET /api/incidents/{id}/analysis`) | Allow *(full)* | Allow *(full)* | Allow *(full)* | Sanitized | `require_active_user` + `_build_viewer_safe_result` |
| Trigger sequential two-agent analysis (`POST /api/incidents/{id}/analyze`) | Allow | Allow | Deny | Deny | `require_role("ADMIN", "OPERATOR")` + service-layer check |
| Execute any registered agent (`POST /api/agents/{agent_id}/execute`) | Allow | Allow | Deny | Deny | `require_role("ADMIN", "OPERATOR")` + service-layer check |
| Replay another user's `Idempotency-Key` execution | Allow | Conflict (`409`) | Deny (`403`) | Deny (`403`) | `AgentExecutionService._handle_duplicate` |

### D. Approvals & Risk-Tiered Policy Gates

| Capability | `ADMIN` | `OPERATOR` | `ANALYST` | `VIEWER` | Backend Guard |
|---|---|---|---|---|---|
| View approval queue (`GET /api/approvals`) | Allow | Allow | Allow | Allow | `require_active_user` |
| Decide approval (`approve` / `reject` / `request_evidence`) by approval ID | Allow | Deny | Deny | Deny | `require_admin` |
| Decide pending approval by incident ID (`POST /api/incidents/{id}/decide`) | Allow | Deny | Deny | Deny | `require_admin` |

### E. Knowledge Base, Audit Trail, Simulator & Evaluation

| Capability | `ADMIN` | `OPERATOR` | `ANALYST` | `VIEWER` | Backend Guard |
|---|---|---|---|---|---|
| Search & view Knowledge Base documents (`GET /api/kb*`) | Allow | Allow | Allow | Allow | `require_active_user` |
| Create Knowledge Base document (`POST /api/kb`) | Allow | Deny | Deny | Deny | `require_admin` |
| View audit events & verify SHA-256 hash chain | Allow | Allow | Allow | Allow | `require_active_user` |
| Export audit trail CSV (`GET /api/audit/export.csv`) | Allow | Allow | Allow | Allow | `require_active_user` |
| Stream an existing simulation (`GET /api/simulator/stream/{sim_id}`) | Allow | Allow | Allow | Allow | `require_active_user` |
| Run simulation (`POST /api/simulator/run`) | Allow | Deny | Deny | Deny | `require_admin` |
| View evaluation metrics (`GET /api/evaluation`) | Allow | Allow | Allow | Allow | `require_active_user` |
| Run evaluation suite (`POST /api/evaluation/run`) | Allow | Deny | Deny | Deny | `require_admin` |

### F. System Configuration, Sandbox & User Administration

| Capability | `ADMIN` | `OPERATOR` | `ANALYST` | `VIEWER` | Backend Guard |
|---|---|---|---|---|---|
| View system status (`GET /api/system/status`) | Allow | Allow | Allow | Allow | `require_active_user` |
| Switch execution mode (`DEMO` / `SANDBOX` / `LIVE`) | Allow | Deny | Deny | Deny | `require_admin` |
| Configure runtime Gemini API key & model | Allow | Deny | Deny | Deny | `require_admin` |
| Inject sandbox fault or reset sandbox target | Allow | Deny | Deny | Deny | `require_admin` |
| Reset database to seed state (`POST /api/reset`) | Allow | Deny | Deny | Deny | `require_admin` |
| List, view, create, update, activate, deactivate users (`/api/users*`) | Allow | Deny | Deny | Deny | `require_admin` |
| Revoke another user's sessions (`/api/users/{id}/revoke-sessions`) | Allow | Deny | Deny | Deny | `require_admin` |
| Initiate admin password reset / issue temporary password | Allow | Deny | Deny | Deny | `require_admin` |

---

## 3. Data Visibility & Payload Sanitization (`ANALYST` vs. `VIEWER`)

The key behavioral difference between the two read-only roles (**`ANALYST`** and **`VIEWER`**) is server-side payload sanitization on agent execution records, two-agent analysis results, and exported incident summary reports.

### Agent Execution Records (`sanitize_execution_for_role`)

Defined in [`agents/repositories/execution_repository.py`](agents/repositories/execution_repository.py):

| Field | `ADMIN` / `OPERATOR` / `ANALYST` | `VIEWER` |
|---|---|---|
| `id`, `agent_id`, `agent_version`, `incident_id`, `request_id`, `correlation_id`, `status` | Included | Included |
| `error_code`, `error_message`, `started_at`, `completed_at`, `duration_ms`, `created_at`, `updated_at` | Included | Included |
| `requested_by`, `requested_by_id`, `requested_by_role`, `idempotency_key` | Included | **Hidden (omitted)** |
| `input_data` (raw inputs / logs / metadata) | Full dict | **`null`** |
| `output_data` | Full output dict | **Reduced summary:** `schema_version`, `status`, `confidence`, `warnings`, `error` only |
| `sanitized` | `false` / omitted | **`true`** |

### Two-Agent Analysis Response (`_build_viewer_safe_result` & `_format_agent_summary`)

Defined in [`agents/services/analysis_service.py`](agents/services/analysis_service.py) (also reused by [`backend/app/services/report_exporter.py`](backend/app/services/report_exporter.py)):

| Field | `ADMIN` / `OPERATOR` / `ANALYST` | `VIEWER` |
|---|---|---|
| Agent 01 (`triage_correlation`) result | Full deterministic + AI triage result | Curated fields only: `classification` (`category`, `subcategory`, display names), `severity`, `priority`, `normalized_incident.service`, `correlation` (`decision`, `explanation`), `correlated_incident_ids`, and safe `ai_triage` subset (no raw logs/inputs) |
| Agent 02 (`root_cause_analysis`) result | Full result | Curated fields: `agent_id`, `incident_id`, `status`, `analysis_method`, `category`, `probable_root_cause`, `cause_explanation`, `confidence`, `confidence_type`, `requires_manual_verification`, `evidence`, `recommended_actions`, `resolution_steps`, `verification_steps`, `upstream_execution_id` |
| `warnings` | Included | Empty list `[]` |
| `output` (raw execution output object) | Included | **`null`** |

---

## 4. Authentication & Authorization Guard Tiers

All interactive guards live in [`backend/app/security/dependencies.py`](backend/app/security/dependencies.py) and validate the Bearer JWT **plus** an active server-side SQLite session (`auth_sessions`). Roles and account status (`is_active`, `must_change_password`) are always loaded fresh from the database rather than trusted from JWT claims.

| Guard Tier | Dependency / Helper | Who Passes | Failure Status & Behavior |
|---|---|---|---|
| **Public** | None | Anyone (unauthenticated) | Rate-limited on login/refresh/forgot/reset endpoints |
| **Webhook (M2M)** | `verify_webhook_auth` | Alertmanager / monitoring systems with valid HMAC-SHA256 (`X-Aegis-Signature` / `X-Hub-Signature-256`) or shared secret (`X-Webhook-Secret` / Bearer) | `503` if webhook secret unconfigured; `401` if missing/invalid signature or secret |
| **Authenticated** | `require_authenticated_user` | Any active user (`is_active = 1`), **even if `must_change_password = 1`** | `401` if missing/invalid token, revoked session, missing user, or deactivated account (`AUTH_ACCESS_DENIED` logged) |
| **Active User** | `require_active_user` | Any active user with `must_change_password = 0` (`ADMIN`, `OPERATOR`, `ANALYST`, `VIEWER`) | `403` with *"Password change required before accessing operational resources."* if password change is pending |
| **Operator+** | `require_role("ADMIN", "OPERATOR")` | `ADMIN`, `OPERATOR` (active, password current) | `403` + `AUTH_ACCESS_DENIED` audit log entry |
| **Admin Only** | `require_admin` | `ADMIN` only (active, password current) | `403` + `AUTH_ACCESS_DENIED` audit log entry |

---

## 5. Frontend Route & UI Visibility vs. Backend Enforcement

The React frontend uses `ProtectedRoute` ([`frontend/src/components/auth/ProtectedRoute.tsx`](frontend/src/components/auth/ProtectedRoute.tsx)) for all authenticated routes and `AdminRoute` ([`frontend/src/components/auth/AdminRoute.tsx`](frontend/src/components/auth/AdminRoute.tsx)) for User Management.

| UI Route / Control | `ADMIN` | `OPERATOR` | `ANALYST` | `VIEWER` | UI Behavior & Backend Alignment |
|---|---|---|---|---|---|
| `#/users` (User Management page & sidebar link) | Visible & allowed | Hidden (`AdminRoute` → Unauthorized) | Hidden (`AdminRoute` → Unauthorized) | Hidden (`AdminRoute` → Unauthorized) | **Aligned:** hidden in nav, blocked by `AdminRoute`, enforced by `require_admin` |
| Profile menu → **Reset Demo Data (Admin)** | Visible | Hidden | Hidden | Hidden | **Aligned:** hidden in UI, enforced by `require_admin` |
| Incident Detail → **Run AI Analysis** (`IncidentAnalysisSection.tsx`) | Enabled | Enabled | Disabled (read-only note) | Disabled (read-only note + sanitized banner) | **Aligned:** gated by `canRunAnalysis`, enforced by `require_role("ADMIN", "OPERATOR")` |
| Incidents page → Action menu (**Approve / Escalate / Rollback**) | Visible (when status applies) | Hidden | Hidden | Hidden | **Aligned:** gated by `isAdmin`, enforced by `require_admin` |
| Profile / Sessions / Dashboard / Incidents / Audit / KB / Agents / Simulator / Evaluation | Visible | Visible | Visible | Visible | All authenticated routes accessible via `ProtectedRoute` |
| **Approval Queue** → Approve / Reject buttons (`ApprovalQueuePage.tsx`) | Works (`200`) | Rendered → `403` | Rendered → `403` | Rendered → `403` | **Note:** UI does not currently hide/disable buttons for non-admins; backend strictly enforces `require_admin` |
| **Connectors Modal** → Execution Mode & Gemini Key (`ConsoleShell.tsx`) | Works (`200`) | Rendered → `403` | Rendered → `403` | Rendered → `403` | **Note:** UI does not currently hide/disable controls for non-admins; backend strictly enforces `require_admin` |
| **KB / Simulator / Evaluation** mutating actions | Works (`200`) | Rendered → `403` | Rendered → `403` | Rendered → `403` | **Note:** Backend strictly enforces `require_admin` on `POST /api/kb`, `POST /api/simulator/run`, `POST /api/evaluation/run`, `POST /api/sandbox/*` |

---

## 6. Complete API Endpoint Reference

### Auth Router (`backend/app/api/auth_routes.py`)
| Method | Endpoint | Access |
|---|---|---|
| `GET` | `/api/auth/capabilities` | Public |
| `POST` | `/api/auth/login` | Public (rate-limited) |
| `POST` | `/api/auth/refresh` | CSRF + HttpOnly refresh cookie (rate-limited) |
| `POST` | `/api/auth/logout` | Public (CSRF check if cookie-only) |
| `POST` | `/api/auth/forgot-password` | Public (rate-limited) |
| `POST` | `/api/auth/reset-password` | Public (rate-limited) |
| `POST` | `/api/auth/logout-all` | `require_authenticated_user` |
| `GET` | `/api/auth/me` | `require_authenticated_user` |
| `POST` | `/api/auth/change-password` | `require_authenticated_user` |
| `GET` | `/api/auth/sessions` | `require_active_user` |
| `DELETE` | `/api/auth/sessions/{session_id}` | `require_active_user` *(owner-only)* |

### User & Profile Router (`backend/app/api/user_routes.py`)
| Method | Endpoint | Access |
|---|---|---|
| `GET` | `/api/profile` | `require_active_user` |
| `PATCH` | `/api/profile` | `require_active_user` *(full name only)* |
| `GET` | `/api/users` | `ADMIN` |
| `POST` | `/api/users` | `ADMIN` |
| `GET` | `/api/users/{user_id}` | `ADMIN` |
| `PATCH` | `/api/users/{user_id}` | `ADMIN` |
| `POST` | `/api/users/{user_id}/activate` | `ADMIN` |
| `POST` | `/api/users/{user_id}/deactivate` | `ADMIN` |
| `POST` | `/api/users/{user_id}/revoke-sessions` | `ADMIN` |
| `POST` | `/api/users/{user_id}/initiate-password-reset` | `ADMIN` |

### Agent Router (`backend/app/api/agent_routes.py`)
| Method | Endpoint | Access |
|---|---|---|
| `GET` | `/api/agents/executions` | `require_active_user` *(sanitized for `VIEWER`)* |
| `GET` | `/api/agents/executions/{execution_id}` | `require_active_user` *(sanitized for `VIEWER`)* |
| `GET` | `/api/agents/{agent_id}` | `require_active_user` |
| `POST` | `/api/agents/{agent_id}/execute` | `ADMIN`, `OPERATOR` |

### Core Operations Router (`backend/app/api/routes.py`)
| Method | Endpoint | Access |
|---|---|---|
| `GET` | `/api/health` | Public |
| `POST` | `/api/webhooks/alertmanager` | `verify_webhook_auth` (HMAC-SHA256 / secret) |
| `GET` | `/api/bootstrap`, `/api/search`, `/api/dashboard`, `/api/telemetry`, `/api/agents`, `/api/system/status`, `/api/host/metrics`, `/api/sandbox/status` | `require_active_user` |
| `GET` | `/api/incidents`, `/api/incidents/{incident_id}` | `require_active_user` |
| `GET` | `/api/incidents/{incident_id}/analysis` | `require_active_user` *(sanitized for `VIEWER`)* |
| `GET` | `/api/incidents/{incident_id}/summary` | `require_active_user` *(AI analysis sanitized for `VIEWER`)* |
| `POST` | `/api/incidents/{incident_id}/analyze` | `ADMIN`, `OPERATOR` |
| `POST` | `/api/incidents/ingest`, `/api/incidents/{incident_id}/decide`, `/api/incidents/{incident_id}/escalate`, `/api/incidents/{incident_id}/rollback` | `ADMIN` |
| `GET` | `/api/approvals` | `require_active_user` |
| `POST` | `/api/approvals/{approval_id}/decide` | `ADMIN` |
| `GET` | `/api/audit`, `/api/audit/verify`, `/api/audit/export.csv` | `require_active_user` |
| `GET` | `/api/kb`, `/api/kb/{doc_id}` | `require_active_user` |
| `POST` | `/api/kb` | `ADMIN` |
| `POST` | `/api/notifications/read-all`, `/api/notifications/{notif_id}/read` | `require_active_user` |
| `GET` | `/api/simulator/stream/{sim_id}` | `require_active_user` |
| `POST` | `/api/simulator/run` | `ADMIN` |
| `GET` | `/api/evaluation` | `require_active_user` |
| `POST` | `/api/evaluation/run` | `ADMIN` |
| `POST` | `/api/reset`, `/api/system/execution-mode`, `/api/system/gemini-key`, `/api/sandbox/fault`, `/api/sandbox/reset` | `ADMIN` |

---

## 7. Additional Security & Policy Rules

- **No self-registration & no default credentials:** Public registration is disabled (`registration_enabled: false`). The initial `ADMIN` account must be created interactively via `python -m backend.app.scripts.create_admin`.
- **Last active admin safeguard:** [`UserService._assert_not_last_active_admin`](backend/app/services/user_service.py) rejects deactivating or demoting the last active `ADMIN` account with `409 Conflict`.
- **Automatic session revocation:** Deactivating a user revokes all their active sessions in the same database transaction; changing an email invalidates pending password reset tokens.
- **Role vs. AI Agent Policy Scopes:** User RBAC roles govern *human* access to the console and API. Separately, [`PolicyEngine`](backend/app/services/policy.py) (`v2.4-strict`) governs which *AI agents* (`triage`, `investigation`, `executor`, `validation`) can invoke specific remediation tools and which risk tiers require human (`ADMIN`) approval (`k8s_tls_hot_reload`, `ssh_purge_and_reload`, `k8s_rollout_restart`, `k8s_rollout_undo`).
