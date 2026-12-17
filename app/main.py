"""Application factory and ASGI entry point (`uvicorn app.main:asgi`)."""
from contextlib import asynccontextmanager

import socketio
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.common import handlers
from app.common.middleware import CoreMiddleware, ErrorBoundaryMiddleware
from app.common.rate_limit import limits
from app.common.serialize import ApiJSONResponse
from app.config import settings
from app.db import engine, ping
from app.logger import logger
from app.modules.ai.router import module as ai
from app.modules.alerts.router import module as alerts
from app.modules.analytics.router import module as analytics
from app.modules.analytics.service import live_stats
from app.modules.assets.router import module as assets
from app.modules.audit.router import module as audit
from app.modules.auth.router import module as auth
from app.modules.incidents.router import module as incidents
from app.modules.ip_reputation.router import module as ip_reputation
from app.modules.logs.router import ingest_module, module as logs
from app.modules.reports.router import module as reports
from app.modules.sources.router import module as sources
from app.modules.system.router import module as system
from app.modules.system.service import start_system_sampler, stop_system_sampler
from app.modules.threat_intel.router import module as threat_intel
from app.modules.users.router import module as users
from app.realtime.socket import close_socket, init_socket, sio

# Everything under /api/v1 except ingestion shares the general API rate limit (ingestion has its own).
MODULES = [auth, users, sources, logs, alerts, incidents, threat_intel, ip_reputation, ai, analytics, audit,
           assets, reports, system]

DESCRIPTION = "AI-powered SIEM and threat intelligence backend."


@asynccontextmanager
async def lifespan(_: FastAPI):
    await ping()  # fail fast when the database is unreachable
    init_socket(live_stats)
    start_system_sampler()
    logger.info(f"SOC Command Center listening on port {settings.PORT}")
    yield
    logger.info("shutting down")
    stop_system_sampler()
    await close_socket()
    await engine.dispose()


def create_app() -> FastAPI:
    app = FastAPI(
        title="Enterprise SOC Command Center API",
        version="1.0.0",
        description=DESCRIPTION,
        lifespan=lifespan,
        default_response_class=ApiJSONResponse,
        docs_url="/api/docs" if settings.swagger_enabled else None,
        openapi_url="/api/docs.json" if settings.swagger_enabled else None,
        redoc_url=None,
    )
    handlers.register(app)

    # Innermost first: error boundary, then CORS, then request id / headers / limits / metrics.
    app.add_middleware(ErrorBoundaryMiddleware)
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins,
                       allow_methods=["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"], allow_headers=["*"])
    app.add_middleware(CoreMiddleware)

    @app.get("/health", include_in_schema=False)
    async def health():
        return {"status": "ok"}

    @app.get("/ready", include_in_schema=False)
    async def ready():
        try:
            await ping()
            return {"status": "ready"}
        except Exception:  # noqa: BLE001
            return ApiJSONResponse({"status": "database unavailable"}, status_code=503)

    for module in MODULES:
        app.include_router(module.router, prefix="/api/v1", dependencies=[Depends(limits.api)])
    app.include_router(ingest_module.router, prefix="/api/v1")  # own rate limit, larger body, API-key auth
    return app


fastapi_app = create_app()
_sio_app = socketio.ASGIApp(sio, socketio_path="socket.io")


async def asgi(scope, receive, send):
    """Socket.IO lives at /socket.io (same path as before); everything else is the FastAPI app."""
    if scope["type"] in ("http", "websocket") and scope["path"].startswith("/socket.io"):
        return await _sio_app(scope, receive, send)
    return await fastapi_app(scope, receive, send)
