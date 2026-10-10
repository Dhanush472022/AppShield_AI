import logging
from typing import Dict, Set, Optional
from datetime import datetime
from pathlib import Path
from app.config import settings

logger = logging.getLogger(__name__)

_DISPOSABLE_DOMAINS_CACHE: Optional[Set[str]] = None


def _get_disposable_domains() -> Set[str]:
    global _DISPOSABLE_DOMAINS_CACHE
    if _DISPOSABLE_DOMAINS_CACHE is not None:
        return _DISPOSABLE_DOMAINS_CACHE

    domains = set()
    path = settings.DATASET_ROOT / "metadata" / "raw" / "disposable_email_domains.txt"
    if path.exists():
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    d = line.strip().lower()
                    if d and not d.startswith("#"):
                        domains.add(d)
        except Exception as e:
            logger.warning(f"Failed to read disposable email domains: {e}")

    _DISPOSABLE_DOMAINS_CACHE = domains
    return _DISPOSABLE_DOMAINS_CACHE


def analyze_developer(developer_info: Dict) -> Dict:
    """
    developer_info expected shape:
    {
        "name": str, "account_created_year": int, "total_apps": int,
        "average_rating": float, "is_verified": bool, "prior_takedowns": int,
        "email": str, "website": str
    }
    """
    current_year = datetime.utcnow().year
    account_created_year = developer_info.get("account_created_year")
    account_age = None
    if isinstance(account_created_year, int):
        account_age = max(0, current_year - account_created_year)

    risk = 0.0
    reasons = []

    # 1. Account age heuristics
    if account_age is not None:
        if account_age < 1:
            risk += 0.35
            reasons.append("Developer account is less than a year old.")
        elif account_age < 2:
            risk += 0.15
            reasons.append("Developer account is relatively new (under 2 years).")

    # 2. Portfolio breadth
    total_apps = developer_info.get("total_apps")
    if total_apps is not None and total_apps <= 1:
        risk += 0.15
        reasons.append("Developer has published only one app.")

    # 3. Store verification
    if "is_verified" in developer_info and developer_info.get("is_verified") is False:
        risk += 0.15
        reasons.append("Developer identity is not verified by the store.")

    # 4. Rating history
    avg_rating = developer_info.get("average_rating")
    if avg_rating is not None and avg_rating < 3.0:
        risk += 0.15
        reasons.append("Developer's other apps have low average ratings.")

    # 5. Prior enforcement history
    prior_takedowns = developer_info.get("prior_takedowns")
    if prior_takedowns is not None and prior_takedowns > 0:
        risk += min(0.3, prior_takedowns * 0.1)
        reasons.append(f"Developer has {prior_takedowns} prior app takedown(s) on record.")

    # 6. Disposable / Throwaway email detection (from 9,200+ domain blocklist)
    email = str(developer_info.get("email") or "").strip().lower()
    if email and "@" in email:
        domain = email.split("@")[-1].strip()
        disposable_domains = _get_disposable_domains()
        if domain in disposable_domains:
            risk += 0.45
            reasons.append(
                f"Developer contact email ({email}) uses a known burner/disposable email domain ({domain}), "
                "characteristic of throwaway fraudulent publisher accounts."
            )

    # 7. Unverified redirect website or shortener
    website = str(developer_info.get("website") or "").strip().lower()
    if website:
        if any(h in website for h in ["t.me/", "telegram.me/", "bit.ly/", "tinyurl.com/", "wa.me/"]):
            risk += 0.25
            reasons.append(
                f"Developer support website redirects to an unverified shortlink/messaging channel ({website}) instead of a verified corporate domain."
            )

    risk = min(1.0, risk)
    if not reasons:
        if developer_info and developer_info.get("name"):
            reasons.append("Developer information is limited, but no negative reputation signals were found.")
        else:
            risk = 0.45
            reasons.append("No verified developer identity or store registration on record (unverified third-party publisher).")

    return {
        "module": "developer_reputation",
        "score": round(risk, 4),
        "account_age_years": account_age,
        "reasons": reasons,
    }
