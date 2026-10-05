"""
Module 3: APK Static Analysis
Uses Androguard to parse the manifest, activities, services, receivers,
permissions, native libs, and API calls of an APK file.

Real production version should run this against Androguard's Analysis object.
This stub defines the exact extraction contract so a real implementation can
be dropped in without touching callers (fusion engine, routers, etc).
"""
from typing import Dict, List

SUSPICIOUS_API_CALLS = {
    "sendTextMessage", "getDeviceId", "getSubscriberId", "execHttpRequest",
    "loadClass", "DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader",
    "Runtime.exec", "getInstalledPackages", "su",
}

# Signatures left by popular Android APK modding, patching, and piracy toolchains
MOD_FRAMEWORK_SIGNATURES = {
    "bin.mt.plus": "MT Manager APK tampering toolkit",
    "bin.mt.signature": "MT Manager signature verification bypass",
    "com.chelpus": "Lucky Patcher in-app billing & license bypass",
    "chelpus": "Lucky Patcher hook framework",
    "np.manager": "NP Manager bytecode modification engine",
    "de.robv.android.xposed": "Xposed Framework runtime bytecode hook",
    "org.lsposed": "LSPosed dynamic hook framework",
    "com.saurik.substrate": "Substrate native code injection framework",
    "com.applisto.appcloner": "App Cloner repackaging engine",
}


def analyze_apk_static(manifest_data: Dict) -> Dict:
    """
    manifest_data expected shape:
    {
        "activities": [...], "services": [...], "receivers": [...],
        "api_calls": [...], "native_libs": [...], "min_sdk": int,
        "target_sdk": int, "is_debuggable": bool, "uses_reflection": bool,
        "mod_signatures": [...]
    }
    """
    api_calls = set(manifest_data.get("api_calls", []))
    suspicious_hits = api_calls & SUSPICIOUS_API_CALLS
    mod_signatures = manifest_data.get("mod_signatures", [])

    risk = 0.0
    reasons: List[str] = []

    # 1. Mod framework signatures (direct proof of tampering/modding)
    if mod_signatures:
        risk += min(0.60, len(mod_signatures) * 0.35)
        for sig in mod_signatures[:3]:
            label = MOD_FRAMEWORK_SIGNATURES.get(sig, "Third-party modding framework")
            reasons.append(f"Detected APK modding signature ({sig}): {label}.")

    # 2. Dynamic bytecode injection
    dynamic_loaders = {"DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader"} & api_calls
    if dynamic_loaders:
        risk += 0.25
        reasons.append(
            f"Uses dynamic Dalvik bytecode loading ({', '.join(dynamic_loaders)}) "
            f"to execute external or unverified code payloads."
        )

    # 3. Suspicious APIs (telephony spying, command execution)
    other_suspicious = suspicious_hits - dynamic_loaders
    if other_suspicious:
        risk += min(0.35, len(other_suspicious) * 0.10)
        reasons.append(f"Calls {len(other_suspicious)} sensitive runtime API(s): {', '.join(sorted(other_suspicious))}.")

    # 4. Debuggable flag
    if manifest_data.get("is_debuggable"):
        risk += 0.20
        reasons.append("APK is compiled in debug mode (android:debuggable=true), common in unofficial / test builds.")

    # 5. Reflection / obfuscation
    if manifest_data.get("uses_reflection"):
        risk += 0.15
        reasons.append("Uses Java reflection (Class.forName) to obscure API calls from static scanners.")

    # 6. Outdated Android API level
    if manifest_data.get("min_sdk", 21) < 16:
        risk += 0.10
        reasons.append("Targets an obsolete minimum SDK version (< API 16), bypassing modern Android security sandboxes.")

    risk = min(1.0, risk)
    if not reasons:
        reasons.append("No suspicious static patterns or modding signatures detected in APK bytecode.")

    return {
        "module": "apk_static_analysis",
        "score": round(risk, 4),
        "suspicious_api_calls": sorted(suspicious_hits),
        "mod_signatures": mod_signatures,
        "reasons": reasons,
    }
