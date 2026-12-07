from __future__ import annotations

from fastapi import FastAPI

from app.api.routes import create_router
from app.config import AISettings


def create_app(settings: AISettings | None = None, analyzer=None) -> FastAPI:
    cfg = settings or AISettings.from_env()
    application = FastAPI(
        title="IncidentIQ AI Engine",
        version="0.1.0",
        docs_url="/docs" if cfg.env != "production" else None,
        redoc_url=None,
    )
    application.include_router(create_router(cfg, analyzer=analyzer))
    return application


app = create_app()
