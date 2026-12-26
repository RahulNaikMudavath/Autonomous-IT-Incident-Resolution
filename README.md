# Autonomous IT Incident Resolution (`AegisOps`)

> **Center for Artificial Intelligence & Machine Learning** · Product + Innovation + Applied Research

A controlled multi-agent AI operations console that detects, correlates, investigates, plans, executes (under risk-tiered policy gates), validates, and audits IT incidents — combining the **React 19 + TypeScript + Tailwind v4 AI Studio Console UI** with a **Python FastAPI + Google Gemini + Hybrid RAG + SQLite SHA-256 Audit Backend**.

## Architecture
- **Frontend (`frontend/`):** React 19 + TypeScript + Vite + Tailwind CSS v4 + Lucide + Motion (all 11 Stitch screens integrated with hash routing, `⌘K` global search, notifications, and live backend synchronization via `/api/bootstrap` & REST mutations).
- **Multi-Agent Workflow (`backend/`):** Orchestrator, Triage & Correlation, Investigation & RCA, Remediation Planner, Executor, Validation & Reporting powered by `google-genai` (Gemini) with deterministic offline fallback.
- **RAG Grounding:** Hybrid BM25/TF-IDF + optional Gemini embeddings (`gemini-embedding-001`) over approved runbooks, historical tickets, and system documentation.
- **Risk & Human Approval Layer (`v2.4-strict`):** Read-only diagnostics and low-risk steps execute under policy; high-impact mutations pause for explicit operator approval.
- **Immutable Audit Trail:** Append-only SQLite ledger with SHA-256 hash chaining (`prev_hash` → `event_hash`).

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
