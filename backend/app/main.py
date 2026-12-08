from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from backend.app.api.routes import (
    audit_service,
    dashboard_summary,
    get_evaluation_metrics,
    get_incident_detail,
    get_sidebar_counts,
    list_agents,
    list_approvals,
    list_audit_events,
    list_incidents,
    rag_service,
    router as api_router,
)
from backend.app.config import settings
from backend.app.db.seed import seed_database

BASE_DIR = Path(__file__).resolve().parents[2]
FRONTEND_DIR = BASE_DIR / "frontend"

templates = Jinja2Templates(directory=str(FRONTEND_DIR / "templates"))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    seed_database(force=False)
    yield


app = FastAPI(
    title="Autonomous IT Incident Resolution (AegisOps)",
    version="1.0.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR / "static")), name="static")
app.include_router(api_router)


def _base_context(request: Request, active_nav: str, page_title: str) -> dict[str, Any]:
    return {
        "request": request,
        "active_nav": active_nav,
        "page_title": page_title,
        "counts": get_sidebar_counts(),
        "operator_name": settings.default_operator_name,
        "operator_initials": settings.default_operator_initials,
        "policy_version": settings.policy_version,
    }


@app.get("/", response_class=HTMLResponse)
def page_landing(request: Request):
    return templates.TemplateResponse(request, "landing.html", {"request": request})


@app.get("/dashboard", response_class=HTMLResponse)
def page_dashboard(request: Request):
    ctx = _base_context(request, "dashboard", "Dashboard | Autonomous IT Incident Resolution")
    ctx["summary"] = dashboard_summary()
    return templates.TemplateResponse(request, "dashboard.html", ctx)


@app.get("/incidents", response_class=HTMLResponse)
def page_incidents(request: Request, view: str = "table"):
    if view == "board":
        return page_incidents_board(request)
    ctx = _base_context(request, "incidents", "Incidents — Table View | Autonomous IT Incident Resolution")
    ctx["data"] = list_incidents(per_page=12)
    return templates.TemplateResponse(request, "incidents_table.html", ctx)


@app.get("/incidents/board", response_class=HTMLResponse)
def page_incidents_board(request: Request):
    ctx = _base_context(request, "incidents", "Incidents — Board View | Autonomous IT Incident Resolution")
    data = list_incidents(per_page=50)
    cols = {
        "Investigating": [],
        "Awaiting Approval": [],
        "Resolved": [],
        "Escalated": [],
    }
    for inc in data["items"]:
        if inc["status"] in cols:
            cols[inc["status"]].append(inc)
    ctx["data"] = data
    ctx["columns"] = cols
    return templates.TemplateResponse(request, "incidents_board.html", ctx)


@app.get("/incidents/{incident_id}", response_class=HTMLResponse)
def page_incident_detail(request: Request, incident_id: str):
    try:
        inc = get_incident_detail(incident_id)
    except HTTPException:
        raise HTTPException(status_code=404, detail="Incident not found")
    ctx = _base_context(request, "incidents", f"{inc['id']} — {inc['title']} | Autonomous IT Incident Resolution")
    ctx["inc"] = inc
    return templates.TemplateResponse(request, "incident_detail.html", ctx)


@app.get("/approvals", response_class=HTMLResponse)
def page_approvals(request: Request):
    ctx = _base_context(request, "approvals", "Pending Approvals | Autonomous IT Incident Resolution")
    ctx["approvals"] = list_approvals()
    return templates.TemplateResponse(request, "approvals.html", ctx)


@app.get("/agents", response_class=HTMLResponse)
def page_agents(request: Request):
    ctx = _base_context(request, "agents", "Agent Fleet | Autonomous IT Incident Resolution")
    ctx["agents"] = list_agents()["items"]
    return templates.TemplateResponse(request, "agents.html", ctx)


@app.get("/audit-trail", response_class=HTMLResponse)
def page_audit_trail(request: Request):
    ctx = _base_context(request, "audit", "Audit Trail | Autonomous IT Incident Resolution")
    ctx["audit"] = list_audit_events(per_page=10)
    return templates.TemplateResponse(request, "audit_trail.html", ctx)


@app.get("/knowledge-base", response_class=HTMLResponse)
def page_knowledge_base(request: Request, q: str = "logrotate disk prod-db"):
    ctx = _base_context(request, "kb", "Knowledge Base | Autonomous IT Incident Resolution")
    ctx["kb"] = rag_service.search(query=q)
    return templates.TemplateResponse(request, "knowledge_base.html", ctx)


@app.get("/simulator", response_class=HTMLResponse)
def page_simulator(request: Request):
    ctx = _base_context(request, "simulator", "Simulation Lab | Autonomous IT Incident Resolution")
    return templates.TemplateResponse(request, "simulator.html", ctx)


@app.get("/evaluation", response_class=HTMLResponse)
def page_evaluation(request: Request):
    ctx = _base_context(request, "evaluation", "Evaluation Metrics | Autonomous IT Incident Resolution")
    ctx["eval"] = get_evaluation_metrics()
    return templates.TemplateResponse(request, "evaluation.html", ctx)
