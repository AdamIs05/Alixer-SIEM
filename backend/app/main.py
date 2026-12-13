# this is made by Adam Iskandar @adamiiskandr
# Application entry point: builds the FastAPI app, security headers, CORS, error handling and registers all routers.
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from app.api.v1 import admin, alerts, auth, dashboard, events, health, incidents, ingest, reports, rules, sources, threat_intel, users
from app.core.config import get_settings
from app.core.database import get_engine
from app.services.bootstrap import seed


MAX_BODY = 110 * 1024 * 1024  # 10 files x 10 MB + multipart overhead


@asynccontextmanager
async def lifespan(app: FastAPI):
    from sqlalchemy.orm import Session
    with Session(get_engine()) as db:
        seed(db)
    yield


def create_app() -> FastAPI:
    app = FastAPI(title="Alixer SIEM", version="1.0.0", lifespan=lifespan)
    app.add_middleware(CORSMiddleware, allow_origins=get_settings().cors_origins,
                       allow_credentials=True, allow_methods=["GET", "POST", "PATCH", "DELETE"],
                       allow_headers=["Content-Type", "X-CSRF-Token"])
    @app.middleware("http")
    async def security(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_BODY:
            return JSONResponse({"detail": "Request body too large"}, status_code=413)
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        if request.url.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
            resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return resp

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):  # never leak stack traces or internals
        logging.getLogger("alixer.api").error("unhandled %s on %s %s", type(exc).__name__, request.method, request.url.path)
        return JSONResponse({"detail": "Internal server error"}, status_code=500)

    for r in (auth.router, users.router, health.router, ingest.router, sources.router, events.router,
              alerts.router, incidents.router, rules.router, dashboard.router, threat_intel.router, reports.router, admin.router):
        app.include_router(r, prefix="/api/v1")
    return app


app = create_app()
