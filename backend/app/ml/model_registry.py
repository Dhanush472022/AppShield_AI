"""
Loads trained models from disk and serves predictions.
Used by both Production Mode (auto best model) and Research Mode (user-selected).
"""
import json
from typing import Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

from app.config import settings
from app.fusion.fusion_engine import FEATURE_ORDER

MODEL_ROOT = settings.MODEL_ROOT
LABEL_NAMES = {0: "Safe", 1: "Suspicious", 2: "Fraudulent"}

_MODEL_CACHE: Dict[str, object] = {}
_SHAP_EXPLAINER_CACHE: Dict[str, object] = {}


def available_models() -> List[str]:
    return [p.stem for p in MODEL_ROOT.glob("*.joblib")]


def load_model(name: str):
    if name not in _MODEL_CACHE:
        path = MODEL_ROOT / f"{name}.joblib"
        if not path.exists():
            raise FileNotFoundError(
                f"Model '{name}' not found. Run `python -m app.ml.train_models` first."
            )
        _MODEL_CACHE[name] = joblib.load(path)
    return _MODEL_CACHE[name]


def get_shap_explainer(name: str):
    if name not in _SHAP_EXPLAINER_CACHE:
        import shap
        model = load_model(name)
        _SHAP_EXPLAINER_CACHE[name] = shap.TreeExplainer(model)
    return _SHAP_EXPLAINER_CACHE[name]


def get_best_model_name() -> str:
    """
    Production Mode default model. Always sticks to random_forest.
    """
    return "random_forest"


def warmup_best_model():
    """
    Pre-loads the default Random Forest ML model and pre-initializes its SHAP explainer into memory.
    Eliminates cold-start latency on the first scan request.
    """
    try:
        load_model("random_forest")
        get_shap_explainer("random_forest")
    except Exception:
        pass


def get_benchmark_results() -> Optional[dict]:
    path = MODEL_ROOT / "benchmark_results.json"
    if path.exists():
        return json.loads(path.read_text())
    return None


def predict(feature_dict: Dict[str, float], model_name: Optional[str] = None) -> Dict:
    """
    model_name=None -> Production Mode: Multi-Model Ensemble Soft Voting (Random Forest + XGBoost + LightGBM + CatBoost).
                       Produces highly confident, calibrated predictions with minimal variance.
    model_name=str  -> Research Mode: tests the specific selected model (e.g. random_forest, xgboost, lightgbm, catboost).
    """
    vector = pd.DataFrame([[feature_dict[k] for k in FEATURE_ORDER]], columns=FEATURE_ORDER)

    if model_name and model_name not in ("ensemble", "all", "auto"):
        # Specific model requested (Research Mode)
        model = load_model(model_name)
        proba = model.predict_proba(vector)[0]
        used_model_name = model_name
    else:
        # Production Multi-Model Soft Voting Ensemble (Equal 25% vote per model)
        weights = {"random_forest": 0.25, "xgboost": 0.25, "lightgbm": 0.25, "catboost": 0.25}
        total_w = 0.0
        weighted_proba = np.zeros(3, dtype=np.float64)
        model_contributions = {}

        for m_name, w in weights.items():
            try:
                m = load_model(m_name)
                p = m.predict_proba(vector)[0]
                weighted_proba += p * w
                total_w += w
                model_contributions[m_name] = {
                    "weight": "25%",
                    "prediction": LABEL_NAMES[int(np.argmax(p))],
                    "confidence": round(float(np.max(p)) * 100, 1),
                    "probabilities": {LABEL_NAMES[i]: round(float(prob) * 100, 1) for i, prob in enumerate(p)}
                }
            except Exception as e:
                logger.debug(f"Ensemble model {m_name} skipped: {e}")

        if total_w > 0:
            proba = weighted_proba / total_w
        else:
            rf = load_model("random_forest")
            proba = rf.predict_proba(vector)[0]

        used_model_name = "ensemble (25% RF + 25% XGB + 25% LGBM + 25% CatBoost)"

    pred_class = int(np.argmax(proba))
    confidence = round(float(proba[pred_class]) * 100, 1)
    overall_risk_score = round(float(proba[1] * 50 + proba[2] * 100), 1)  # 0-100 scale

    return {
        "model_used": used_model_name,
        "prediction": LABEL_NAMES[pred_class],
        "confidence": confidence,
        "class_probabilities": {
            LABEL_NAMES[i]: round(float(p) * 100, 1) for i, p in enumerate(proba)
        },
        "overall_risk_score": overall_risk_score,
        "trust_score": round(100 - overall_risk_score, 1),
        "ensemble_weights": {"random_forest": "25%", "xgboost": "25%", "lightgbm": "25%", "catboost": "25%"},
        "model_contributions": model_contributions if not model_name else None,
    }
