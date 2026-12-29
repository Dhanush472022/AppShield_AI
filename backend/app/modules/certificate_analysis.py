"""
Module 5: Certificate Analysis
Extracts and validates the APK's signing certificate (SHA256 fingerprint,
issuer, validity window) against our trusted and malicious certificate registries.
"""
from typing import Dict, Optional
import csv
import logging
from app.config import settings

logger = logging.getLogger(__name__)

# Fallback in case datasets/certificates/processed/ is missing
DEFAULT_TRUSTED_FINGERPRINTS: Dict[str, str] = {
    "38a0f7d505fe180ec64d2e343ec813ec82f58ffb454472b8ac1819ec2b668a65": "WhatsApp LLC",
    "71bb610115e44926618583caea0a2569fa126838a1a1f0a1ea3ec6a2a0ebc850": "Supercell Oy",
    "24ec676cbb9f6470aa1025a507ab3a7b693246ebc60ec56333ea6472ccb725c4": "Meta Platforms Inc.",
    "24bb24c05e47e0aefa68a58a766179d9b613a600f55cfabda274e83344605177": "Google LLC",
    "25f5d6542d207f520eef54f4fa216193e8e8b3635edddb7194f1169729215e22": "Spotify AB",
    "6c8f9462215c2cf081827a5d3f2ec8da1e4113e1765c81f08cb6702e5b7c7b80": "Netflix Inc.",
    "bb933e14e321e1402157f59e33d0e4752dae61c02e072083fa20015a611378d0": "Telegram FZ-LLC",
    "40c6114eb3897b7678e0ad19a86a60bc4b84b8d7950c45582f3484f228cb6151": "PayPal Inc.",
}

DEBUG_OR_MOD_SIGNERS = [
    "android debug", "cn=android debug", "testkey", "cn=testkey",
    "apktool", "mt manager", "np manager", "dex2jar", "bin.mt.plus",
    "chelpus", "vphonegaga"
]

_TRUSTED_CACHE: Optional[Dict[str, str]] = None
_PACKAGE_REGISTRY_CACHE: Optional[Dict[str, str]] = None
_MALICIOUS_CACHE: Optional[Dict[str, dict]] = None


def _load_registries():
    global _TRUSTED_CACHE, _PACKAGE_REGISTRY_CACHE, _MALICIOUS_CACHE
    if _TRUSTED_CACHE is not None:
        return

    _TRUSTED_CACHE = dict(DEFAULT_TRUSTED_FINGERPRINTS)
    _PACKAGE_REGISTRY_CACHE = {
        "com.whatsapp": "38a0f7d505fe180ec64d2e343ec813ec82f58ffb454472b8ac1819ec2b668a65",
        "com.supercell.clashofclans": "71bb610115e44926618583caea0a2569fa126838a1a1f0a1ea3ec6a2a0ebc850",
    }
    _MALICIOUS_CACHE = {}

    trusted_csv = settings.DATASET_ROOT / "certificates" / "processed" / "trusted_fingerprints.csv"
    if trusted_csv.exists():
        try:
            with open(trusted_csv, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    fp = (row.get("sha256_fingerprint") or "").strip().lower()
                    pub = (row.get("publisher") or row.get("app_name") or "Verified Publisher").strip()
                    pkg = (row.get("package_name") or "").strip().lower()
                    if fp:
                        _TRUSTED_CACHE[fp] = pub
                    if pkg and fp:
                        _PACKAGE_REGISTRY_CACHE[pkg] = fp
        except Exception as e:
            logger.warning(f"Failed to read trusted_fingerprints.csv: {e}")

    malicious_csv = settings.DATASET_ROOT / "certificates" / "processed" / "malicious_mod_fingerprints.csv"
    if malicious_csv.exists():
        try:
            with open(malicious_csv, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    fp = (row.get("sha256_fingerprint") or "").strip().lower()
                    signer = (row.get("signer_name") or "").strip().lower()
                    cat = row.get("threat_category", "MALICIOUS")
                    desc = row.get("description", "Known malicious or mod signature")
                    if fp:
                        _MALICIOUS_CACHE[fp] = {"category": cat, "description": desc, "signer": signer}
                    if signer:
                        _MALICIOUS_CACHE[signer] = {"category": cat, "description": desc, "signer": signer}
        except Exception as e:
            logger.warning(f"Failed to read malicious_mod_fingerprints.csv: {e}")


def analyze_certificate(cert_info: Dict, package_name: Optional[str] = None) -> Dict:
    """
    cert_info expected shape:
    {
        "sha256_fingerprint": str, "issuer": str, "self_signed": bool,
        "validity_years": float, "signature_algorithm": str,
        "is_play_store": bool
    }
    """
    _load_registries()

    if not cert_info:
        return {
            "module": "certificate_analysis",
            "score": 0.35,
            "is_debug_cert": False,
            "reasons": ["No cryptographic certificate available — publisher provenance cannot be verified."],
        }

    if cert_info.get("is_play_store"):
        return {
            "module": "certificate_analysis",
            "score": 0.05,
            "is_debug_cert": False,
            "reasons": ["Distributed via Google Play Store — verified and protected by Google Play App Signing."],
        }

    fingerprint = str(cert_info.get("sha256_fingerprint") or "").strip().lower()
    issuer = str(cert_info.get("issuer") or "").strip().lower()
    risk = 0.0
    reasons = []

    pkg_cache = _PACKAGE_REGISTRY_CACHE or {}
    mal_cache = _MALICIOUS_CACHE or {}
    trust_cache = _TRUSTED_CACHE or {}

    # 1. Package Name Impersonation / Cloned App Verification
    clean_pkg = str(package_name or "").strip().lower()
    if clean_pkg and clean_pkg in pkg_cache:
        expected_fp = pkg_cache[clean_pkg]
        if fingerprint and fingerprint != expected_fp:
            # High risk: App declares e.g. com.whatsapp but has an unauthorized signature
            return {
                "module": "certificate_analysis",
                "score": 0.98,
                "is_debug_cert": True,
                "reasons": [
                    f"CRITICAL: Cryptographic Impersonation! The application claims package identity '{clean_pkg}', "
                    "but its signing certificate DOES NOT match the authentic registered publisher. "
                    "This is a confirmed repackaged clone or phishing build."
                ],
            }

    # 2. Check known malicious / modding fingerprints and signer names
    if fingerprint and fingerprint in mal_cache:
        mal_info = mal_cache[fingerprint]
        return {
            "module": "certificate_analysis",
            "score": 0.95,
            "is_debug_cert": True,
            "reasons": [
                f"Flagged by Malicious Certificate Registry ({mal_info.get('category', 'Malicious')}): {mal_info.get('description', 'Known malicious certificate')}."
            ],
        }
    for mal_key, mal_info in mal_cache.items():
        signer_name = (mal_info.get("signer") or "").strip().lower()
        if signer_name and len(signer_name) >= 4 and signer_name in issuer:
            return {
                "module": "certificate_analysis",
                "score": 0.92,
                "is_debug_cert": True,
                "reasons": [
                    f"Signed by known malicious/modding signer '{signer_name}' ({mal_info.get('category', 'Malicious')}): {mal_info.get('description', 'Known malicious certificate')}."
                ],
            }

    # 3. Check known trusted fingerprints
    if fingerprint and fingerprint in trust_cache:
        publisher_name = trust_cache[fingerprint]
        return {
            "module": "certificate_analysis",
            "score": 0.02,
            "is_debug_cert": False,
            "reasons": [f"Signed with a verified cryptographic certificate ({publisher_name})."],
        }

    # 4. Detect Android Debug / Testkey / Mod APK signing certificates by issuer DN
    is_debug_cert = any(sig in issuer for sig in DEBUG_OR_MOD_SIGNERS)
    if is_debug_cert:
        risk += 0.85
        reasons.append(
            f"Signed with an unofficial Debug / Testkey certificate ('{cert_info.get('issuer')}'). "
            "This is a definitive indicator of an unofficial, repackaged, or modded APK."
        )

    # 5. Standard Android release certificates are normally self-signed X.509; only note it mildly
    if cert_info.get("self_signed") is True and not is_debug_cert and not fingerprint:
        risk += 0.15
        reasons.append("App uses an unverified self-signed certificate without an extracted fingerprint.")

    # 6. Check validity period
    raw_validity = cert_info.get("validity_years")
    if isinstance(raw_validity, (int, float)) and not isinstance(raw_validity, bool):
        validity_years = float(raw_validity)
        if validity_years < 3:
            risk += 0.25
            reasons.append(f"Certificate validity period is suspiciously short ({validity_years:.1f} years).")
        elif validity_years > 75:
            risk += 0.15
            reasons.append(f"Certificate validity period is artificially inflated ({validity_years:.1f} years), typical of automated modders.")

    # 7. Check weak or legacy signature algorithms
    weak_algos = {"MD5withRSA", "SHA1withRSA"}
    if cert_info.get("signature_algorithm") in weak_algos:
        risk += 0.25
        reasons.append(f"Uses a weak/deprecated signature algorithm ({cert_info.get('signature_algorithm')}).")

    risk = min(1.0, max(risk, 0.25 if not reasons else risk))
    if not reasons:
        reasons.append("Certificate is valid but publisher fingerprint is not in the pre-trusted allowlist.")

    return {
        "module": "certificate_analysis",
        "score": round(risk, 4),
        "is_debug_cert": is_debug_cert,
        "reasons": reasons,
    }
