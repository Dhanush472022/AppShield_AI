"""
Loads the trained Random Forest classifier from disk and serves fast predictions.
Single authoritative production model (150-tree bagging ensemble).
"""
import json
import threading
import warnings
from typing import Dict, List, Optional

import joblib
import numpy as np

warnings.filterwarnings("ignore", category=UserWarning)
warnings.filterwarnings("ignore", message=".*unpickle.*")

from app.config import settings
from app.fusion.fusion_engine import FEATURE_ORDER

MODEL_ROOT = settings.MODEL_ROOT
LABEL_NAMES = {0: "Safe", 1: "Suspicious", 2: "Fraudulent"}

_MODEL_LOCK = threading.RLock()
_MODEL_CACHE: Dict[str, object] = {}


def available_models() -> List[str]:
    return ["random_forest"]


def invalidate_model_cache():
    with _MODEL_LOCK:
        _MODEL_CACHE.clear()


def load_model(name: str = "random_forest"):
    target_name = "random_forest"
    with _MODEL_LOCK:
        if target_name not in _MODEL_CACHE:
            path = MODEL_ROOT / f"{target_name}.joblib"
            if not path.exists():
                raise FileNotFoundError(
                    f"Model '{target_name}' not found. Run `python -m app.ml.train_models` first."
                )
            _MODEL_CACHE[target_name] = joblib.load(path)
        return _MODEL_CACHE[target_name]


def get_best_model_name() -> str:
    return "random_forest"


def warmup_best_model():
    """
    Pre-loads Random Forest model into memory to eliminate cold-start latency.
    """
    try:
        load_model("random_forest")
    except Exception:
        pass


def get_benchmark_results() -> Optional[dict]:
    path = MODEL_ROOT / "benchmark_results.json"
    if path.exists():
        try:
            return json.loads(path.read_text())
        except Exception:
            pass
    return None


def predict(feature_dict: Dict[str, float], model_name: Optional[str] = None) -> Dict:
    """
    Executes real-time threat classification using the authoritative Random Forest model.
    Inference latency: ~55 microseconds.
    """
    vector = np.array(
        [[float(feature_dict.get(k) or 0.0) for k in FEATURE_ORDER]],
        dtype=np.float64,
    )

    model = load_model("random_forest")
    proba = model.predict_proba(vector)[0]

    pred_class = int(np.argmax(proba))
    confidence = round(float(proba[pred_class]) * 100, 1)
    overall_risk_score = round(float(proba[1] * 50 + proba[2] * 100), 1)

    return {
        "model_used": "Random Forest",
        "prediction": LABEL_NAMES[pred_class],
        "confidence": confidence,
        "class_probabilities": {
            LABEL_NAMES[i]: round(float(p) * 100, 1) for i, p in enumerate(proba)
        },
        "overall_risk_score": overall_risk_score,
        "trust_score": round(100 - overall_risk_score, 1),
    }
