from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from agents.core.registry import agent_registry, initialize_agent_registry
from backend.app.api.agent_routes import router as agent_router
from backend.app.api.auth_routes import router as auth_router
from backend.app.api.routes import router as api_router
from backend.app.api.user_routes import router as user_router
from backend.app.config import settings
from backend.app.db.seed import seed_database
from backend.app.services.audit import AuditService


BASE_DIR = Path(__file__).resolve().parents[2]
DIST_DIR = BASE_DIR / "frontend" / "dist"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _ = settings.effective_jwt_secret
    seed_database(force=False)
    audit = AuditService()

    def _audit_registered(meta) -> None:
        audit.record_event(
            incident_id="AGENTS",
            agent=meta.agent_id,
            event_type="Decision",
            risk_tier="Low",
            details=f"[agent_registered] Registered {meta.name} v{meta.version}",
            actor="system",
            result="Success",
            payload={
                "event_code": "agent_registered",
                "agent_id": meta.agent_id,
                "agent_version": meta.version,
                "agent_type": meta.agent_type.value,
                "capabilities": list(meta.capabilities),
                "foundation_stage": meta.foundation_stage,
            },
        )

    initialize_agent_registry(agent_registry, on_registered=_audit_registered)
    yield


app = FastAPI(
    title="Autonomous IT Incident Resolution (AegisOps)",
    version="2.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "Idempotency-Key"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    # Prevent reset tokens in fragment/query URLs from leaking via browser Referer headers
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


app.include_router(auth_router)
app.include_router(user_router)
app.include_router(agent_router)
app.include_router(api_router)

if (DIST_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(DIST_DIR / "assets")), name="assets")


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API endpoint not found")
    candidate = DIST_DIR / full_path
    if full_path and candidate.is_file():
        return FileResponse(candidate)
    index_file = DIST_DIR / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    return {
        "message": "AegisOps API is running. Run 'npm run build' in frontend/ to serve the React UI.",
        "docs": "/docs",
    }
