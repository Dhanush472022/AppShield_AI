"""
Module 1: Permission Analysis
Input: list of Android permission strings requested by the app + app category
Output: risk score (0-1) + human-readable reasons

Real dataset to plug in: Kaggle "Android Permission Dataset for Malware
Detection" or CICMalDroid2020 permission matrix (see /datasets/permissions/README.md)
"""
from typing import List, Dict, Optional

DANGEROUS_PERMISSIONS = {
    "android.permission.SEND_SMS", "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS", "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS", "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
    "android.permission.READ_CALL_LOG", "android.permission.CALL_PHONE",
    "android.permission.READ_PHONE_STATE", "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.WRITE_SETTINGS",
}

# Critical threat vectors especially dangerous in off-store / modded / sideloaded APKs
CRITICAL_OFFSTORE_PERMISSIONS = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (0.35, "Full device control / screen hijacking (Accessibility Service)"),
    "android.permission.SYSTEM_ALERT_WINDOW": (0.22, "Screen overlay / credential phishing capability (Draw over other apps)"),
    "android.permission.REQUEST_INSTALL_PACKAGES": (0.25, "Silent dropper capability (Install unknown packages)"),
    "android.permission.SEND_SMS": (0.20, "Unauthorized premium SMS sending capability"),
    "android.permission.READ_SMS": (0.18, "OTP & 2FA message interception capability"),
    "android.permission.RECEIVE_SMS": (0.18, "Background SMS interception"),
    "android.permission.READ_CALL_LOG": (0.15, "Call log surveillance capability"),
    "android.permission.READ_PHONE_STATE": (0.12, "Device hardware ID & SIM identity tracking"),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (0.12, "Unrestricted access to all files and media"),
}

CATEGORY_PERMISSION_MISMATCH = {
    "Tools": {"android.permission.SEND_SMS", "android.permission.READ_CONTACTS", "android.permission.READ_CALL_LOG"},
    "Photography": {"android.permission.SEND_SMS", "android.permission.READ_SMS", "android.permission.READ_CALL_LOG"},
    "Entertainment": {"android.permission.SEND_SMS", "android.permission.READ_CALL_LOG", "android.permission.READ_SMS"},
    "Games": {"android.permission.SEND_SMS", "android.permission.READ_SMS", "android.permission.READ_CONTACTS", "android.permission.SYSTEM_ALERT_WINDOW"},
}


GAME_GENRES = {
    "games", "action", "adventure", "arcade", "board", "card", "casino", "casual",
    "educational", "music", "puzzle", "racing", "role playing", "simulation",
    "sports", "strategy", "trivia", "word",
}


def analyze_permissions(permissions: Optional[List[str]] = None, category: str = "Unknown") -> Dict:
    clean_perms = [str(p) for p in (permissions or []) if p]
    perm_set = set(clean_perms)
    total = len(perm_set) or 1
    dangerous = sorted(p for p in perm_set if p in DANGEROUS_PERMISSIONS)

    # Detect high-threat sideload vectors
    critical_hits = []
    critical_weight = 0.0
    for perm, (weight, desc) in CRITICAL_OFFSTORE_PERMISSIONS.items():
        if perm in perm_set:
            critical_hits.append((perm, desc))
            critical_weight += weight

    cat_norm = str(category or "Unknown").strip()
    mapped_category = "Games" if cat_norm.lower() in GAME_GENRES else cat_norm
    mismatches = CATEGORY_PERMISSION_MISMATCH.get(mapped_category, set()) & perm_set
    context_penalty = 0.15 * len(mismatches)

    # Anti-padding formula: Malware adds 50+ harmless permissions to dilute dangerous_ratio.
    # We combine dangerous count score + critical threat weights + context mismatch.
    count_score = min(0.60, len(dangerous) * 0.07)
    threat_score = min(0.70, critical_weight * 0.8)

    score = min(1.0, count_score + threat_score + context_penalty)

    reasons = []
    if critical_hits:
        for perm, desc in critical_hits[:3]:
            short_p = perm.split(".")[-1]
            reasons.append(f"High-privilege threat permission detected ({short_p}): {desc}.")

    if dangerous and not critical_hits:
        reasons.append(f"Requests {len(dangerous)} dangerous permissions out of {total} total.")
    elif len(dangerous) >= 5:
        reasons.append(f"Requests an extensive set of {len(dangerous)} sensitive device permissions.")

    if mismatches:
        reasons.append(
            f"Requests permissions unusual for a '{category}' app: "
            f"{', '.join(m.split('.')[-1] for m in mismatches)}."
        )

    if not reasons:
        reasons.append("Permission set looks consistent with declared app category.")

    return {
        "module": "permission_analysis",
        "score": round(score, 4),
        "dangerous_permission_count": len(dangerous),
        "total_permission_count": total,
        "dangerous_permissions": dangerous,
        "critical_permissions": [p for p, _ in critical_hits],
        "reasons": reasons,
    }
