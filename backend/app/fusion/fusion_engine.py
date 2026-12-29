"""
Feature Fusion Layer
Takes the 8 module outputs (permission, review, apk_static, developer,
certificate, icon, screenshot, metadata) and produces the final feature vector fed to
the ML classification layer.

Screenshot analysis feeds icon/UI-clone signal separately and is folded
into icon_similarity_risk for the fusion vector to keep the classifier's
feature set stable across module additions (extend FEATURE_ORDER when a
new independent module is added).
"""
from typing import Dict, List, Optional

FEATURE_ORDER = [
    "permission_risk",
    "review_risk",
    "apk_static_risk",
    "developer_risk",
    "certificate_risk",
    "icon_similarity_risk",
    "metadata_risk",
]


def _safe_score(mod_output: Optional[Dict], default: float = 0.0) -> float:
    if not isinstance(mod_output, dict):
        return default
    val = mod_output.get("score")
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(max(0.0, min(1.0, val)))
    return default


def build_feature_vector(module_outputs: Dict[str, Dict]) -> Dict[str, float]:
    """
    module_outputs: {
        "permission_analysis": {...score...},
        "review_analysis": {...},
        "apk_static_analysis": {...},
        "developer_reputation": {...},
        "certificate_analysis": {...},
        "icon_similarity": {...},
        "screenshot_analysis": {...},   # optional, blended into icon risk when active
        "metadata_analysis": {...},
    }
    """
    outputs = module_outputs if isinstance(module_outputs, dict) else {}
    icon_risk = _safe_score(outputs.get("icon_similarity"), 0.0)
    screenshot_mod = outputs.get("screenshot_analysis")
    if (
        isinstance(screenshot_mod, dict)
        and screenshot_mod.get("status") != "skipped"
        and int(screenshot_mod.get("screenshots_analyzed") or 0) > 0
        and int(screenshot_mod.get("reference_count") or 0) > 0
        and isinstance(screenshot_mod.get("score"), (int, float))
    ):
        screenshot_risk = _safe_score(screenshot_mod, 0.0)
        icon_risk = round((icon_risk * 0.7) + (screenshot_risk * 0.3), 4)

    return {
        "permission_risk": _safe_score(outputs.get("permission_analysis"), 0.0),
        "review_risk": _safe_score(outputs.get("review_analysis"), 0.0),
        "apk_static_risk": _safe_score(outputs.get("apk_static_analysis"), 0.0),
        "developer_risk": _safe_score(outputs.get("developer_reputation"), 0.0),
        "certificate_risk": _safe_score(outputs.get("certificate_analysis"), 0.0),
        "icon_similarity_risk": icon_risk,
        "metadata_risk": _safe_score(outputs.get("metadata_analysis"), 0.0),
    }


def vector_to_list(feature_dict: Dict[str, float]) -> List[float]:
    return [feature_dict[k] for k in FEATURE_ORDER]
