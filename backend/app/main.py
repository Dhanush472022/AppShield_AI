"""
AppShield AI — FastAPI entrypoint.
Run with: uvicorn app.main:app --reload --port 8000
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

import logging
import threading

from app.config import settings
from app.db.mongo import ping_mongo, init_db
from app.routers import auth, datasets_router, models_router, reports_router, scan, copilot_router

logger = logging.getLogger(__name__)

app = FastAPI(
    title=settings.APP_NAME,
    description="AI-based fraudulent Android application detection platform",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in settings.CORS_ORIGINS.split(",")
        if origin.strip()
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(copilot_router.router)
app.include_router(scan.router)
app.include_router(auth.router)
app.include_router(models_router.router)
app.include_router(datasets_router.router)
app.include_router(reports_router.router)

from fastapi.staticfiles import StaticFiles
from pathlib import Path

AVATARS_DIR = Path(__file__).resolve().parent / "static" / "avatars"
AVATARS_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static/avatars", StaticFiles(directory=str(AVATARS_DIR)), name="avatars")


@app.on_event("startup")
def on_startup():
    if ping_mongo():
        logger.info("Connected to MongoDB successfully.")
        init_db()
    else:
        logger.warning(
            "MongoDB is not currently reachable on configured MONGO_URL. "
            "Running with in-memory / local fallback."
        )

    def _warmup():
        try:
            from app.ml.model_registry import warmup_best_model
            warmup_best_model()
        except Exception:
            pass

    threading.Thread(target=_warmup, daemon=True, name="model_warmup").start()


@app.get("/api/health")
def health():
    mongo_ok = ping_mongo()
    return {
        "status": "ok" if mongo_ok else "degraded",
        "app": settings.APP_NAME,
        "env": settings.ENV,
        "mongodb": "connected" if mongo_ok else "offline",
        "mongodb_online": mongo_ok,
    }

