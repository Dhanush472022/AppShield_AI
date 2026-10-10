"""
Module 3: APK Static Analysis
Uses Androguard to parse manifest, activities, services, receivers,
permissions, native libs, and Dalvik API calls of an APK file against
the modern malware and threat rules dataset.
"""
from typing import Dict, List, Set, Optional
import json
import logging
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

_MODERN_RULES_CACHE: Optional[Dict] = None


def _load_modern_rules():
    global _MODERN_RULES_CACHE
    if _MODERN_RULES_CACHE is not None:
        return

    _MODERN_RULES_CACHE = {}
    rules_path = settings.DATASET_ROOT / "apk_static" / "processed" / "modern_malware_api_rules.json"
    if rules_path.exists():
        try:
            with open(rules_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                _MODERN_RULES_CACHE = data.get("vectors", {})
        except Exception as e:
            logger.warning(f"Failed to read modern_malware_api_rules.json: {e}")


_URLHAUS_HOSTS_CACHE: Optional[Set[str]] = None

TRUSTED_HOST_ALLOWLIST = {
    "github.com", "raw.githubusercontent.com", "gitlab.com",
    "google.com", "drive.google.com", "googleapis.com", "gstatic.com", "android.com", "googleusercontent.com",
    "microsoft.com", "azure.com", "windows.net", "office.com",
    "apple.com", "icloud.com",
    "amazon.com", "amazonaws.com", "cloudfront.net",
    "cloudflare.com", "fastly.net", "akamai.net", "akamaized.net",
    "facebook.com", "fbcdn.net", "meta.com", "whatsapp.com", "instagram.com",
    "twitter.com", "twimg.com", "x.com",
    "discord.com", "cdn.discordapp.com", "slack.com",
    "dropbox.com", "box.com", "onedrive.live.com",
    "w3.org", "schema.org", "apache.org", "mozilla.org",
}


def _is_trusted_host(host: str) -> bool:
    h = host.lower().strip()
    return h in TRUSTED_HOST_ALLOWLIST or any(h.endswith("." + th) for th in TRUSTED_HOST_ALLOWLIST)


def _get_urlhaus_hosts() -> Set[str]:
    global _URLHAUS_HOSTS_CACHE
    if _URLHAUS_HOSTS_CACHE is not None:
        return _URLHAUS_HOSTS_CACHE

    hosts = set()
    feed_path = settings.DATASET_ROOT / "apk_static" / "raw" / "urlhaus_malicious_urls.csv"
    if feed_path.exists():
        try:
            import pandas as pd
            from urllib.parse import urlparse
            df = pd.read_csv(feed_path, on_bad_lines="skip")
            if "url" in df.columns:
                for u in df["url"].dropna():
                    try:
                        h = urlparse(str(u)).netloc.split(":")[0].lower()
                        if h and not h.startswith("#") and not _is_trusted_host(h):
                            hosts.add(h)
                    except Exception:
                        pass
        except Exception as e:
            logger.warning(f"Failed to load URLhaus threat feed: {e}")

    _URLHAUS_HOSTS_CACHE = hosts
    return _URLHAUS_HOSTS_CACHE


def get_all_suspicious_apis() -> Set[str]:
    _load_modern_rules()
    apis = set(DEFAULT_SUSPICIOUS_API_CALLS)
    if _MODERN_RULES_CACHE:
        for vec in _MODERN_RULES_CACHE.values():
            for sig in vec.get("signatures", []):
                apis.add(sig)
    return apis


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
    api_calls = set(manifest_data.get("api_calls", []))
    all_suspicious = get_all_suspicious_apis()
    suspicious_hits = api_calls & all_suspicious
    mod_signatures = manifest_data.get("mod_signatures", [])

    risk = 0.0
    reasons: List[str] = []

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
    dynamic_loaders = {"DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader", "dalvik.system.DexFile", "loadDex"} & api_calls
    if dynamic_loaders:
        risk += 0.30
        reasons.append(
            f"Uses dynamic Dalvik bytecode loading ({', '.join(dynamic_loaders)}) "
            f"to execute external or unverified code payloads."
        )

    # 3. Accessibility Service & Overlay abuse (Banking Trojan signals)
    accessibility_hits = {"AccessibilityService", "AccessibilityNodeInfo", "performAction", "ACTION_CLICK"} & api_calls
    if accessibility_hits:
        risk += 0.35
        reasons.append(
            f"Abuses Android Accessibility APIs ({', '.join(accessibility_hits)}) "
            f"— characteristic of mobile banking Trojans, screen readers, and automated clickers."
        )

    overlay_hits = {"TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT", "Settings.canDrawOverlays"} & api_calls
    if overlay_hits:
        risk += 0.25
        reasons.append(
            f"Calls screen overlay APIs ({', '.join(overlay_hits)}) — capable of fake login overlay phishing."
        )

    # 4. Telephony & SMS interception
    sms_hits = {"sendTextMessage", "sendMultipartTextMessage", "Telephony.Sms"} & api_calls
    if sms_hits:
        risk += 0.30
        reasons.append(
            f"Uses background SMS transmission APIs ({', '.join(sms_hits)}) — potential toll fraud or OTP theft."
        )

    # 5. Device ID / Contact exfiltration
    data_theft = {"getDeviceId", "getSubscriberId", "getSimSerialNumber", "ContactsContract.Contacts", "CallLog.Calls"} & api_calls
    if data_theft:
        risk += 0.20
        reasons.append(f"Harvests sensitive hardware/phonebook identifiers: {', '.join(sorted(data_theft))}.")

    # 6. Notification listener / OTP theft
    notification_hits = {"NotificationListenerService", "getActiveNotifications", "StatusBarNotification"} & api_calls
    if notification_hits:
        risk += 0.30
        reasons.append(
            f"Hooks into device notification stream ({', '.join(notification_hits)}) "
            f"— characteristic of 2FA SMS & banking notification stealers."
        )

    # 7. Device Admin privilege escalation
    device_admin_hits = {"DevicePolicyManager", "lockNow", "resetPassword", "wipeData", "ACTION_ADD_DEVICE_ADMIN"} & api_calls
    if device_admin_hits:
        risk += 0.30
        reasons.append(
            f"Requests Device Administration control ({', '.join(device_admin_hits)}) "
            f"— used by screen locker ransomware and persistent malware."
        )

    # 8. Anti-analysis / Root detection
    anti_analysis = {"isDebuggerConnected", "su", "/system/bin/su", "/system/xbin/su", "checkSuBinary"} & api_calls
    if anti_analysis:
        risk += 0.15
        reasons.append(f"Includes anti-analysis or root evasion mechanisms: {', '.join(sorted(anti_analysis))}.")

    # 9. Battery optimization bypass (Background persistence)
    battery_hits = {"ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS", "isIgnoringBatteryOptimizations"} & api_calls
    if battery_hits:
        risk += 0.15
        reasons.append(
            f"Requests Doze battery whitelist ({', '.join(battery_hits)}) to remain stealthily persistent."
        )

    # 7. Debuggable flag
    if manifest_data.get("is_debuggable"):
        risk += 0.20
        reasons.append("APK is compiled in debug mode (android:debuggable=true), common in unofficial / test builds.")

    # 8. Reflection / obfuscation
    if manifest_data.get("uses_reflection"):
        risk += 0.15
        reasons.append("Uses Java reflection (Class.forName) to obscure API calls from static scanners.")

    # 9. Outdated Android API level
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
