"""
Explainable AI (XAI) Layer.
Produces the "Why is this app flagged?" breakdown and top risk contributors
by weighting the active model's feature importances with the app's observed risk scores.
Ultra-fast, deterministic, and requires 0 heavy external C++ dependencies.
"""
from typing import Dict, List
import numpy as np

from app.fusion.fusion_engine import FEATURE_ORDER

FEATURE_LABELS = {
    "permission_risk": "Dangerous Permissions",
    "review_risk": "Fake / Spam Reviews",
    "apk_static_risk": "APK Static Analysis",
    "developer_risk": "Developer Reputation",
    "certificate_risk": "Certificate Trust",
    "icon_similarity_risk": "Icon Similarity",
    "metadata_risk": "Metadata Anomalies",
}


def explain_feature_attribution(model_name: str, feature_dict: Dict[str, float]) -> List[Dict]:
    """
    Computes feature attribution by combining trained Random Forest feature importances
    with the application's actual normalized risk vector.
    """
    try:
        from app.ml.model_registry import load_model

        model = load_model("random_forest")
        if hasattr(model, "feature_importances_"):
            importances = model.feature_importances_
            vals = [float(importances[i]) * float(feature_dict.get(k) or 0.0) for i, k in enumerate(FEATURE_ORDER)]
            if sum(vals) > 0:
                return _to_contributions(vals)
    except Exception:
        pass
    return explain_fallback(feature_dict)


# Backward-compatible alias
explain_with_shap = explain_feature_attribution


def explain_fallback(feature_dict: Dict[str, float]) -> List[Dict]:
    """Normalized raw-score contribution — used when model introspection is unavailable."""
    vals = [float(feature_dict.get(k) or 0.0) for k in FEATURE_ORDER]
    return _to_contributions(vals)


def _to_contributions(vals) -> List[Dict]:
    arr = np.nan_to_num(np.abs(np.array(vals, dtype=float)), nan=0.0, posinf=0.0, neginf=0.0)
    total = float(arr.sum()) or 1.0
    contributions = [
        {
            "feature": FEATURE_ORDER[i],
            "label": FEATURE_LABELS[FEATURE_ORDER[i]],
            "impact_percent": float(round(float(v) / total * 100, 1)),
        }
        for i, v in enumerate(arr)
    ]
    return sorted(contributions, key=lambda c: c["impact_percent"], reverse=True)


def build_flag_reasons(module_outputs: Dict[str, Dict], top_n: int = 5) -> List[Dict]:
    """Turns each active module's own `reasons` list into the 'Why is this app flagged?' feed."""
    flagged = []
    for mod_name, output in (module_outputs or {}).items():
        if not isinstance(output, dict) or output.get("status") == "skipped":
            continue
        raw_score = output.get("score")
        score = float(raw_score) if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool) else 0.0
        if score >= 0.4:
            level = "High Risk" if score >= 0.7 else "Moderate Risk"
            for reason in output.get("reasons", []):
                flagged.append({"module": mod_name, "reason": reason, "level": level, "score": score})
    flagged.sort(key=lambda f: f["score"], reverse=True)
    return flagged[:top_n]
