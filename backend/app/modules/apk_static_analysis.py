"""
Module 3: APK Static Analysis
Uses Androguard to parse manifest, activities, services, receivers,
permissions, native libs, and Dalvik API calls of an APK file against
the modern malware and threat rules dataset.
"""
from typing import Dict, List, Set, Optional, FrozenSet
import json
import logging
import threading
from pathlib import Path
from app.config import settings

logger = logging.getLogger(__name__)

# Base API calls to inspect
DEFAULT_SUSPICIOUS_API_CALLS = {
    "sendTextMessage", "sendMultipartTextMessage", "getDeviceId", "getSubscriberId",
    "getSimSerialNumber", "getLine1Number", "execHttpRequest", "loadClass",
    "DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader", "dalvik.system.DexFile",
    "Runtime.exec", "ProcessBuilder", "getInstalledPackages", "su",
    "AccessibilityService", "AccessibilityNodeInfo", "performAction",
    "TYPE_APPLICATION_OVERLAY", "Settings.canDrawOverlays",
    "ContactsContract.Contacts", "CallLog.Calls", "isDebuggerConnected"
}

# Signatures left by popular Android APK modding, patching, and piracy toolchains
DEFAULT_MOD_FRAMEWORK_SIGNATURES = {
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

_CACHE_LOCK = threading.RLock()
_MODERN_RULES_CACHE: Optional[Dict] = None
_ALL_SUSPICIOUS_APIS_CACHE: Optional[FrozenSet[str]] = None


def _load_modern_rules():
    global _MODERN_RULES_CACHE
    with _CACHE_LOCK:
        if _MODERN_RULES_CACHE is not None:
            return

        loaded: Dict = {}
        rules_path = settings.DATASET_ROOT / "apk_static" / "processed" / "modern_malware_api_rules.json"
        if rules_path.exists():
            try:
                with open(rules_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    loaded = data.get("vectors", {}) or {}
            except Exception as e:
                logger.warning(f"Failed to read modern_malware_api_rules.json: {e}")
        _MODERN_RULES_CACHE = loaded


_URLHAUS_HOSTS_CACHE: Optional[Set[str]] = None


def _get_urlhaus_hosts() -> Set[str]:
    global _URLHAUS_HOSTS_CACHE
    with _CACHE_LOCK:
        if _URLHAUS_HOSTS_CACHE is not None:
            return _URLHAUS_HOSTS_CACHE

        hosts = set()
        feed_path = settings.urlhaus_path
        if feed_path.exists():
            try:
                import csv
                from urllib.parse import urlparse
                with feed_path.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
                    reader = csv.DictReader(line for line in fh if not line.startswith("#"))
                    for row in reader:
                        u = row.get("url")
                        if not u:
                            continue
                        try:
                            h = urlparse(str(u)).netloc.split(":")[0].lower()
                            if h and not h.startswith("#") and not settings.is_trusted_host(h):
                                hosts.add(h)
                        except Exception:
                            pass
            except Exception as e:
                logger.warning(f"Failed to load URLhaus threat feed: {e}")

        _URLHAUS_HOSTS_CACHE = hosts
        return _URLHAUS_HOSTS_CACHE


def get_all_suspicious_apis() -> FrozenSet[str]:
    global _ALL_SUSPICIOUS_APIS_CACHE
    with _CACHE_LOCK:
        if _ALL_SUSPICIOUS_APIS_CACHE is not None:
            return _ALL_SUSPICIOUS_APIS_CACHE
        _load_modern_rules()
        apis = set(DEFAULT_SUSPICIOUS_API_CALLS)
        if _MODERN_RULES_CACHE:
            for vec in _MODERN_RULES_CACHE.values():
                for sig in vec.get("signatures", []):
                    apis.add(sig)
        _ALL_SUSPICIOUS_APIS_CACHE = frozenset(apis)
        return _ALL_SUSPICIOUS_APIS_CACHE


SUSPICIOUS_API_CALLS = get_all_suspicious_apis()
MOD_FRAMEWORK_SIGNATURES = DEFAULT_MOD_FRAMEWORK_SIGNATURES


def analyze_apk_static(manifest_data: Dict) -> Dict:
    """
    manifest_data expected shape:
    {
        "activities": [...], "services": [...], "receivers": [...],
        "api_calls": [...], "native_libs": [...], "min_sdk": int,
        "target_sdk": int, "is_debuggable": bool, "uses_reflection": bool,
        "mod_signatures": [...], "network_hosts": [...]
    }
    """
    _load_modern_rules()
    manifest_data = manifest_data if isinstance(manifest_data, dict) else {}
    raw_api_calls = manifest_data.get("api_calls") or []
    api_calls = set(str(c) for c in raw_api_calls if c)
    all_suspicious = get_all_suspicious_apis()
    suspicious_hits = api_calls & all_suspicious
    mod_signatures = manifest_data.get("mod_signatures") or []

    risk = 0.0
    reasons: List[str] = []
    scored_apis: Set[str] = set()

    # 1. Mod framework signatures (direct proof of tampering/modding)
    if mod_signatures:
        risk += min(0.60, len(mod_signatures) * 0.35)
        for sig in mod_signatures[:3]:
            label = MOD_FRAMEWORK_SIGNATURES.get(sig, "Third-party modding framework")
            reasons.append(f"Detected APK modding signature ({sig}): {label}.")

    # 1b. Active C2 & Malicious URL detection (Abuse.ch URLhaus threat feed)
    network_hosts = manifest_data.get("network_hosts", []) or manifest_data.get("c2_endpoints", [])
    if network_hosts:
        urlhaus_hosts = _get_urlhaus_hosts()
        c2_hits = [h for h in network_hosts if str(h).lower().strip() in urlhaus_hosts]
        if c2_hits:
            risk += min(0.65, 0.40 + len(c2_hits) * 0.15)
            sample_hits = ", ".join(sorted(set(c2_hits))[:3])
            reasons.append(
                f"Contains active malicious host/C2 endpoint ({sample_hits}) "
                "matching abuse.ch URLhaus live mobile malware intelligence."
            )

    # 2. Dynamic bytecode injection (Packers, dynamic droppers)
    dynamic_loaders = {"DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader", "dalvik.system.DexFile", "loadDex", "loadClass"} & api_calls
    if dynamic_loaders:
        scored_apis |= dynamic_loaders
        risk += 0.30
        reasons.append(
            f"Uses dynamic Dalvik bytecode loading ({', '.join(sorted(dynamic_loaders))}) "
            f"to execute external or unverified code payloads."
        )

    # 3. Accessibility Service & Overlay abuse (Banking Trojan signals)
    accessibility_hits = {"AccessibilityService", "AccessibilityNodeInfo", "performAction", "ACTION_CLICK"} & api_calls
    if accessibility_hits:
        scored_apis |= accessibility_hits
        risk += 0.35
        reasons.append(
            f"Abuses Android Accessibility APIs ({', '.join(sorted(accessibility_hits))}) "
            f"— characteristic of mobile banking Trojans, screen readers, and automated clickers."
        )

    overlay_hits = {"TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT", "Settings.canDrawOverlays"} & api_calls
    if overlay_hits:
        scored_apis |= overlay_hits
        risk += 0.25
        reasons.append(
            f"Calls screen overlay APIs ({', '.join(sorted(overlay_hits))}) — capable of fake login overlay phishing."
        )

    # 4. Telephony & SMS interception
    sms_hits = {"sendTextMessage", "sendMultipartTextMessage", "Telephony.Sms"} & api_calls
    if sms_hits:
        scored_apis |= sms_hits
        risk += 0.30
        reasons.append(
            f"Uses background SMS transmission APIs ({', '.join(sorted(sms_hits))}) — potential toll fraud or OTP theft."
        )

    # 5. Device ID / Contact / Reconnaissance exfiltration
    data_theft = {"getDeviceId", "getSubscriberId", "getSimSerialNumber", "getLine1Number", "ContactsContract.Contacts", "CallLog.Calls", "getInstalledPackages"} & api_calls
    if data_theft:
        scored_apis |= data_theft
        risk += 0.20
        reasons.append(f"Harvests sensitive hardware/phonebook/package identifiers: {', '.join(sorted(data_theft))}.")

    # 6. Notification listener / OTP theft
    notification_hits = {"NotificationListenerService", "getActiveNotifications", "StatusBarNotification"} & api_calls
    if notification_hits:
        scored_apis |= notification_hits
        risk += 0.30
        reasons.append(
            f"Hooks into device notification stream ({', '.join(sorted(notification_hits))}) "
            f"— characteristic of 2FA SMS & banking notification stealers."
        )

    # 7. Device Admin privilege escalation
    device_admin_hits = {"DevicePolicyManager", "lockNow", "resetPassword", "wipeData", "ACTION_ADD_DEVICE_ADMIN"} & api_calls
    if device_admin_hits:
        scored_apis |= device_admin_hits
        risk += 0.30
        reasons.append(
            f"Requests Device Administration control ({', '.join(sorted(device_admin_hits))}) "
            f"— used by screen locker ransomware and persistent malware."
        )

    # 8. Shell / Native command execution & hidden HTTP requests
    exec_hits = {"Runtime.exec", "ProcessBuilder", "execHttpRequest"} & api_calls
    if exec_hits:
        scored_apis |= exec_hits
        risk += 0.25
        reasons.append(
            f"Invokes low-level shell/network execution APIs ({', '.join(sorted(exec_hits))})."
        )

    # 9. Anti-analysis / Root detection
    anti_analysis = {"isDebuggerConnected", "su", "/system/bin/su", "/system/xbin/su", "checkSuBinary"} & api_calls
    if anti_analysis:
        scored_apis |= anti_analysis
        risk += 0.15
        reasons.append(f"Includes anti-analysis or root evasion mechanisms: {', '.join(sorted(anti_analysis))}.")

    # 10. Battery optimization bypass (Background persistence)
    battery_hits = {"ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS", "isIgnoringBatteryOptimizations"} & api_calls
    if battery_hits:
        scored_apis |= battery_hits
        risk += 0.15
        reasons.append(
            f"Requests Doze battery whitelist ({', '.join(sorted(battery_hits))}) to remain stealthily persistent."
        )

    # 11. Score any additional modern_malware_api_rules.json vectors not already covered above
    if _MODERN_RULES_CACHE:
        for vec_name, vec in _MODERN_RULES_CACHE.items():
            vec_sigs = set(vec.get("signatures", []))
            unscored_hits = (vec_sigs & api_calls) - scored_apis
            if unscored_hits:
                scored_apis |= unscored_hits
                sev = float(vec.get("severity", 0.5) or 0.5)
                risk += min(0.35, sev * 0.35)
                desc = vec.get("description") or vec_name.replace("_", " ").title()
                reasons.append(f"Matched {vec_name} rules ({', '.join(sorted(unscored_hits)[:3])}): {desc}")

    # 12. Debuggable flag
    if manifest_data.get("is_debuggable"):
        risk += 0.20
        reasons.append("APK is compiled in debug mode (android:debuggable=true), common in unofficial / test builds.")

    # 13. Reflection / obfuscation
    if manifest_data.get("uses_reflection"):
        risk += 0.15
        reasons.append("Uses Java reflection (Class.forName) to obscure API calls from static scanners.")

    # 14. Outdated Android API level
    raw_min_sdk = manifest_data.get("min_sdk")
    if isinstance(raw_min_sdk, (int, float)) and not isinstance(raw_min_sdk, bool) and raw_min_sdk < 16:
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
