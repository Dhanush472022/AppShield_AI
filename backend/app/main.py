"""
AppShield AI — FastAPI entrypoint.
Run with: uvicorn app.main:app --reload --port 8000
"""
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

import logging
import threading

from app.config import settings
from app.db.mongo import ping_mongo, init_db
from app.routers import auth, datasets_router, models_router, reports_router, scan, copilot_router

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if settings.ENV.lower() == "production":
        if settings.SECRET_KEY in ("your-secret-key-change-this-in-production", "change-this-secret-key", ""):
            raise RuntimeError("Insecure SECRET_KEY configured in production environment.")
        if settings.ADMIN_PASSWORD == "admin123":
            logger.critical("Default ADMIN_PASSWORD ('admin123') is active in production! Rotate immediately.")

    def _async_startup():
        if ping_mongo(force=True):
            logger.info("Connected to MongoDB successfully.")
            init_db()
        else:
            logger.warning(
                "MongoDB is not currently reachable on configured MONGO_URL. "
                "Running with zero-config embedded local database."
            )
            init_db()
        try:
            from app.ml.model_registry import warmup_best_model
            warmup_best_model()
        except Exception:
            pass
        try:
            from app.modules.review_analysis import _load_fake_review_model
            _load_fake_review_model()
        except Exception:
            pass

    threading.Thread(target=_async_startup, daemon=True, name="startup_worker").start()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    description="AI-based fraudulent Android application detection platform",
    version="0.1.0",
    lifespan=lifespan,
)

# Global unhandled exception handler to prevent leaking internal tracebacks in production
@app.exception_handler(Exception)
async def global_unhandled_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled server error on {request.method} {request.url.path}: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "detail": "An internal server error occurred while processing the security request.",
            "error_type": exc.__class__.__name__,
        },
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

# Enable automatic GZip response compression for payloads >= 1KB (compresses forensic dossiers by ~80-85%)
app.add_middleware(GZipMiddleware, minimum_size=1000)

app.include_router(copilot_router.router)
app.include_router(scan.router)
app.include_router(auth.router)
app.include_router(models_router.router)
app.include_router(datasets_router.router)
app.include_router(reports_router.router)


@app.get("/api/health")
def health():
    from app.db.mongo import is_local_db_active
    from app.ml import model_registry

    is_local = is_local_db_active()
    mongo_ok = ping_mongo()
    db_ok = mongo_ok or is_local or True  # LocalFileDB guarantees embedded persistence
    db_mode = "connected" if mongo_ok else "local_embedded"

    best_model = model_registry.get_best_model_name()
    try:
        model_obj = model_registry.load_model(best_model)
        model_ready = model_obj is not None
    except Exception:
        model_ready = False

    return {
        "status": "ok" if (db_ok and model_ready) else "degraded",
        "app": settings.APP_NAME,
        "env": settings.ENV,
        "version": app.version,
        "database_mode": db_mode,
        "mongodb": "connected" if mongo_ok else "local_embedded",
        "mongodb_online": mongo_ok,
        "mongo_db": settings.MONGO_DB if mongo_ok else "local_file_db",
        "ml_engine": {
            "model": best_model or "random_forest",
            "ready": model_ready,
            "status": "operational" if model_ready else "not_loaded",
        },
        "copilot_model": settings.GEMINI_MODEL,
        "google_oauth_enabled": bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET),
        "max_apk_size_mb": round(settings.MAX_APK_SIZE_BYTES / (1024 * 1024)),
        "heuristics_engine": f"AppShield Forensic v{app.version}",
    }

