"""
Module 5: Certificate Analysis
Extracts and validates the APK's signing certificate (SHA256 fingerprint,
issuer, validity window) against a trusted-certificate registry.
"""
from typing import Dict, Set

# In production this is a DB table populated from known-good publisher certs
# (e.g. scraped once from verified Play Store listings). Seed with examples.
TRUSTED_FINGERPRINTS: Dict[str, str] = {
    # "aa:bb:cc:...": "WhatsApp LLC"
}


DEBUG_OR_MOD_SIGNERS = [
    "android debug", "cn=android debug", "testkey", "cn=testkey",
    "apktool", "mt manager", "np manager", "dex2jar"
]


def analyze_certificate(cert_info: Dict) -> Dict:
    """
    cert_info expected shape:
    {
        "sha256_fingerprint": str, "issuer": str, "self_signed": bool,
        "validity_years": float, "signature_algorithm": str
    }
    """
    fingerprint = cert_info.get("sha256_fingerprint", "")
    issuer = str(cert_info.get("issuer", "")).lower()
    risk = 0.0
    reasons = []

    is_trusted = fingerprint in TRUSTED_FINGERPRINTS
    if is_trusted:
        return {
            "module": "certificate_analysis",
            "score": 0.02,
            "reasons": [f"Signed with a known trusted certificate ({TRUSTED_FINGERPRINTS[fingerprint]})."],
        }

    # Detect Android Debug / Testkey / Mod APK signing certificates
    is_debug_cert = any(sig in issuer for sig in DEBUG_OR_MOD_SIGNERS)
    if is_debug_cert:
        risk += 0.85
        reasons.append(
            f"Signed with an unofficial Debug / Testkey certificate ('{cert_info.get('issuer')}'). "
            "This is a definitive indicator of an unofficial, repackaged, or modded APK."
        )

    if cert_info.get("self_signed", True) and not is_debug_cert:
        risk += 0.40
        reasons.append("App is signed with an untrusted, self-signed publisher certificate.")

    if cert_info.get("validity_years", 25) < 5:
        risk += 0.20
        reasons.append("Certificate validity period is unusually short.")

    weak_algos = {"MD5withRSA", "SHA1withRSA"}
    if cert_info.get("signature_algorithm") in weak_algos:
        risk += 0.25
        reasons.append(f"Uses a weak/deprecated signature algorithm ({cert_info.get('signature_algorithm')}).")

    if not cert_info:
        risk = 0.45
        reasons.append("No cryptographic certificate available — publisher provenance cannot be verified.")

    risk = min(1.0, max(risk, 0.40 if not reasons else risk))
    if not reasons:
        reasons.append("Certificate does not match any known trusted publisher — treated as unverified.")

    return {
        "module": "certificate_analysis",
        "score": round(risk, 4),
        "is_debug_cert": is_debug_cert,
        "reasons": reasons,
    }
