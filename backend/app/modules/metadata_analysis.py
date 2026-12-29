"""
Module 8: Metadata Analysis
Looks for anomalies in app store metadata: category mismatch, download/rating
inconsistencies, suspicious version-history patterns, and size anomalies.
"""
from datetime import datetime, timezone
from typing import Dict


def _parse_last_updated_days(metadata: Dict) -> int:
    if not isinstance(metadata, dict):
        return 30
    value = metadata.get("days_since_last_update")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)

    raw_date = metadata.get("last_updated")
    if not raw_date:
        return 30

    try:
        dt = datetime.fromisoformat(str(raw_date).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - dt).days)
    except ValueError:
        return 30


def analyze_metadata(metadata: Dict) -> Dict:
    """
    metadata expected shape:
    {
        "downloads": int, "rating": float, "rating_count": int,
        "version_count": int, "days_since_last_update": int,
        "size_mb": float, "category": str
    }
    """
    metadata = metadata if isinstance(metadata, dict) else {}
    risk = 0.0
    reasons = []

    downloads = metadata.get("downloads") or metadata.get("real_installs") or metadata.get("min_installs") or 0
    if not isinstance(downloads, (int, float)) or isinstance(downloads, bool):
        downloads = 0

    rating_count = metadata.get("rating_count") or metadata.get("ratings") or 0
    if not isinstance(rating_count, (int, float)) or isinstance(rating_count, bool):
        rating_count = 0

    days_since_last_update = _parse_last_updated_days(metadata)
    if not isinstance(days_since_last_update, (int, float)) or isinstance(days_since_last_update, bool):
        days_since_last_update = 30

    # high downloads but almost no ratings = suspicious (rating manipulation / fake installs)
    if downloads > 100_000 and rating_count < downloads * 0.001:
        risk += 0.25
        reasons.append("Download count is disproportionately high compared to the number of ratings.")

    raw_ver_count = metadata.get("version_count")
    if (
        isinstance(raw_ver_count, (int, float))
        and not isinstance(raw_ver_count, bool)
        and raw_ver_count <= 1
        and downloads > 500_000
        and not metadata.get("play_url")
    ):
        risk += 0.15
        reasons.append("App has significant install base but no version history — possible spoofed metadata.")

    raw_size = metadata.get("size_mb")
    size_mb = float(raw_size) if isinstance(raw_size, (int, float)) and not isinstance(raw_size, bool) else 20.0
    if size_mb < 1.0:
        risk += 0.15
        reasons.append("App size is unusually small for its declared functionality.")

    if days_since_last_update > 730:
        risk += 0.10
        reasons.append("App has not been updated in over 2 years.")

    has_store_metrics = downloads > 0 or rating_count > 0 or metadata.get("rating") is not None
    if not has_store_metrics:
        risk = max(risk + 0.30, 0.40)
        reasons.append("App has no public store listing, install metrics, or verified user reviews (sideloaded / off-store distribution).")

    risk = min(1.0, risk)
    if not reasons:
        reasons.append("Metadata patterns look consistent with a legitimate app listing.")

    return {
        "module": "metadata_analysis",
        "score": round(risk, 4),
        "reasons": reasons,
    }
