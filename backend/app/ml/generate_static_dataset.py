"""
Generates datasets/apk_static/processed/static_features_dataset.csv
Simulates realistic Dalvik bytecode feature profiles from Android APKs across 11 modern threat vectors.
"""
import numpy as np
import pandas as pd
from pathlib import Path
from app.config import settings

np.random.seed(42)

def generate_static_dataset(n_samples=2500):
    rows = []
    
    # Class 0: Benign (Safe apps: YouTube, Clash of Clans, WhatsApp, etc.)
    # Rare to no suspicious APIs, no mod frameworks, valid SDK targets
    n_benign = int(n_samples * 0.5)
    for _ in range(n_benign):
        has_dynamic = int(np.random.rand() < 0.02)
        has_overlay = int(np.random.rand() < 0.03)
        has_accessibility = int(np.random.rand() < 0.01)
        has_sms = int(np.random.rand() < 0.02)
        has_notification_stealer = int(np.random.rand() < 0.01)
        has_device_admin = int(np.random.rand() < 0.01)
        has_contacts = int(np.random.rand() < 0.08)
        has_root = int(np.random.rand() < 0.04) # some banking apps check root for client defense
        has_exec = int(np.random.rand() < 0.01)
        has_battery_evasion = int(np.random.rand() < 0.03)
        has_mod = 0
        is_debuggable = int(np.random.rand() < 0.01)
        uses_reflection = int(np.random.rand() < 0.12) # standard libraries sometimes use reflection
        min_sdk_obsolete = int(np.random.rand() < 0.02)
        
        # Risk score calculation
        risk = (
            has_dynamic * 0.20 +
            has_overlay * 0.15 +
            has_accessibility * 0.35 +
            has_sms * 0.20 +
            has_notification_stealer * 0.30 +
            has_device_admin * 0.25 +
            has_contacts * 0.10 +
            has_root * 0.05 +
            has_exec * 0.20 +
            has_battery_evasion * 0.10 +
            has_mod * 0.40 +
            is_debuggable * 0.15 +
            uses_reflection * 0.08 +
            min_sdk_obsolete * 0.10
        )
        risk = float(np.clip(risk + np.random.normal(0.04, 0.02), 0.0, 0.28))
        rows.append([
            has_dynamic, has_overlay, has_accessibility, has_sms,
            has_notification_stealer, has_device_admin, has_contacts,
            has_root, has_exec, has_battery_evasion, has_mod, is_debuggable,
            uses_reflection, min_sdk_obsolete, round(risk, 4), 0
        ])

    # Class 1: Suspicious (Adware, heavy utilities, cracked tools, aggressive cleaners)
    n_suspicious = int(n_samples * 0.25)
    for _ in range(n_suspicious):
        has_dynamic = int(np.random.rand() < 0.20)
        has_overlay = int(np.random.rand() < 0.35)
        has_accessibility = int(np.random.rand() < 0.15)
        has_sms = int(np.random.rand() < 0.15)
        has_notification_stealer = int(np.random.rand() < 0.15)
        has_device_admin = int(np.random.rand() < 0.15)
        has_contacts = int(np.random.rand() < 0.45)
        has_root = int(np.random.rand() < 0.30)
        has_exec = int(np.random.rand() < 0.25)
        has_battery_evasion = int(np.random.rand() < 0.35)
        has_mod = int(np.random.rand() < 0.20)
        is_debuggable = int(np.random.rand() < 0.25)
        uses_reflection = int(np.random.rand() < 0.65)
        min_sdk_obsolete = int(np.random.rand() < 0.25)

        risk = (
            has_dynamic * 0.20 +
            has_overlay * 0.15 +
            has_accessibility * 0.35 +
            has_sms * 0.20 +
            has_notification_stealer * 0.30 +
            has_device_admin * 0.25 +
            has_contacts * 0.10 +
            has_root * 0.05 +
            has_exec * 0.20 +
            has_battery_evasion * 0.10 +
            has_mod * 0.40 +
            is_debuggable * 0.15 +
            uses_reflection * 0.08 +
            min_sdk_obsolete * 0.10
        )
        risk = float(np.clip(risk + np.random.normal(0.10, 0.04), 0.30, 0.68))
        rows.append([
            has_dynamic, has_overlay, has_accessibility, has_sms,
            has_notification_stealer, has_device_admin, has_contacts,
            has_root, has_exec, has_battery_evasion, has_mod, is_debuggable,
            uses_reflection, min_sdk_obsolete, round(risk, 4), 1
        ])

    # Class 2: Fraudulent (Banking Trojans, GBWhatsApp clones, Predatory Loan Extortion, Spyware)
    n_fraud = n_samples - n_benign - n_suspicious
    for _ in range(n_fraud):
        has_dynamic = int(np.random.rand() < 0.70)
        has_overlay = int(np.random.rand() < 0.65)
        has_accessibility = int(np.random.rand() < 0.65) # ATS / OTP stealing
        has_sms = int(np.random.rand() < 0.75)
        has_notification_stealer = int(np.random.rand() < 0.60)
        has_device_admin = int(np.random.rand() < 0.55)
        has_contacts = int(np.random.rand() < 0.85)
        has_root = int(np.random.rand() < 0.60)
        has_exec = int(np.random.rand() < 0.65)
        has_battery_evasion = int(np.random.rand() < 0.70)
        has_mod = int(np.random.rand() < 0.55) # MT Manager, Xposed, Lucky Patcher
        is_debuggable = int(np.random.rand() < 0.40)
        uses_reflection = int(np.random.rand() < 0.90)
        min_sdk_obsolete = int(np.random.rand() < 0.45)

        risk = (
            has_dynamic * 0.20 +
            has_overlay * 0.15 +
            has_accessibility * 0.35 +
            has_sms * 0.20 +
            has_notification_stealer * 0.30 +
            has_device_admin * 0.25 +
            has_contacts * 0.10 +
            has_root * 0.05 +
            has_exec * 0.20 +
            has_battery_evasion * 0.10 +
            has_mod * 0.40 +
            is_debuggable * 0.15 +
            uses_reflection * 0.08 +
            min_sdk_obsolete * 0.10
        )
        risk = float(np.clip(risk + np.random.normal(0.15, 0.05), 0.70, 1.0))
        rows.append([
            has_dynamic, has_overlay, has_accessibility, has_sms,
            has_notification_stealer, has_device_admin, has_contacts,
            has_root, has_exec, has_battery_evasion, has_mod, is_debuggable,
            uses_reflection, min_sdk_obsolete, round(risk, 4), 2
        ])

    columns = [
        "has_dynamic_loader", "has_overlay_phish", "has_accessibility_abuse",
        "has_sms_theft", "has_notification_stealer", "has_device_admin",
        "has_contact_theft", "has_root_evasion", "has_exec_command",
        "has_battery_evasion", "has_mod_framework", "is_debuggable",
        "uses_reflection", "min_sdk_obsolete", "static_risk_score", "label"
    ]
    df = pd.DataFrame(rows, columns=columns)
    return df.sample(frac=1, random_state=42).reset_index(drop=True)

if __name__ == "__main__":
    out_dir = settings.DATASET_ROOT / "apk_static" / "processed"
    out_dir.mkdir(parents=True, exist_ok=True)
    df = generate_static_dataset(2500)
    out_file = out_dir / "static_features_dataset.csv"
    df.to_csv(out_file, index=False)
    print(f"Generated {len(df)} samples into {out_file}")
