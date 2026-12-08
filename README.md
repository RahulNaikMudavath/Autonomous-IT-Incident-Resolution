# Autonomous IT Incident Resolution (`AegisOps`)

> **Center for Artificial Intelligence & Machine Learning** · Product + Innovation + Applied Research

A controlled multi-agent AI operations console that detects, correlates, investigates, plans, executes (under risk-tiered policy gates), validates, and audits IT incidents — powered by **Python + FastAPI**, **Google Gemini (with offline deterministic fallback)**, **Hybrid RAG over SQLite**, and the **AegisOps Low-Contrast Flat Graphite UI**.

## Architecture
- **Multi-Agent Workflow:** Orchestrator, Triage & Correlation, Investigation & RCA, Remediation Planner, Executor, Validation & Reporting.
- **RAG Grounding:** Hybrid BM25/TF-IDF + optional Gemini embeddings (`gemini-embedding-001`) over approved runbooks, historical tickets, and system documentation.
- **Risk & Human Approval Layer (`v2.4-strict`):** Read-only diagnostics and low-risk steps execute under policy; high-impact mutations pause for explicit operator approval.
- **Immutable Audit Trail:** Append-only SQLite ledger with SHA-256 hash chaining (`prev_hash` → `event_hash`).
- **Simulation Lab & Evaluation:** 6 live fault-injection scenarios with SSE streaming, plus automated benchmarking across triage accuracy, MTTR, remediation rate, escalation quality, and unsafe-action prevention.

## Quick Start

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env   # Optionally set GEMINI_API_KEY
uvicorn backend.app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser.
