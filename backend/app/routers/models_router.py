"""
Model training, benchmarking, and comparison endpoints.
"""
from pathlib import Path
import threading
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from app.config import settings
from app.ml import model_registry
from app.routers.auth import get_current_active_admin

router = APIRouter(prefix="/api/models", tags=["models"])

_training_lock = threading.Lock()
_training_status = {"status": "idle"}  # idle | running | done | failed


def _run_training(data_path: str) -> None:
    global _training_status
    try:
        from app.ml.train_models import train_all
        train_all(data_path)
        _training_status = {"status": "done"}
    except Exception as exc:
        _training_status = {"status": "failed", "error": str(exc)}


@router.post("/train")
def train_models(
    background_tasks: BackgroundTasks,
    data_path: Optional[str] = None,
    _: dict = Depends(get_current_active_admin),
):
    global _training_status
    dataset_root = settings.DATASET_ROOT.resolve()
    default_path = dataset_root / "combined" / "processed" / "training_data.csv"

    if data_path:
        candidate = Path(data_path).resolve()
        if not candidate.is_relative_to(dataset_root):
            raise HTTPException(status_code=400, detail="Custom data_path must reside inside the datasets directory.")
        target_path = candidate
    else:
        target_path = default_path

    if not target_path.exists() or not target_path.is_file():
        raise HTTPException(status_code=404, detail="Training dataset file not found.")

    with _training_lock:
        if _training_status.get("status") == "running":
            raise HTTPException(status_code=409, detail="Model training is already in progress.")
        _training_status = {"status": "running"}

    background_tasks.add_task(_run_training, str(target_path))
    return {"message": "Training started in background.", "data_path": str(target_path)}


@router.get("/train/status")
def training_status(_: dict = Depends(get_current_active_admin)):
    return _training_status


@router.get("/benchmark")
def get_benchmark():
    results = model_registry.get_benchmark_results()
    if not results:
        raise HTTPException(status_code=404, detail="No benchmark results yet. Run /api/models/train first.")
    return results


@router.get("/available")
def list_available_models():
    return {
        "models": model_registry.available_models(),
        "best_model": model_registry.get_best_model_name(),
    }
