"""
Central configuration for AppShield AI backend.
All paths, thresholds and model registry settings live here so other
agents/devs have ONE place to look when extending the system.
"""
import os
from urllib.parse import urlparse
from pydantic_settings import BaseSettings
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent  # backend/


class Settings(BaseSettings):
    # --- App ---
    APP_NAME: str = "AppShield AI"
    ENV: str = os.getenv("ENV", "development")

    # --- Database (MongoDB) ---
    MONGO_URL: str = os.getenv("MONGO_URL", "mongodb://localhost:27017")
    MONGO_DB: str = os.getenv("MONGO_DB", "appshield_reports")

    # --- Storage paths & limits ---
    DATASET_ROOT: Path = BASE_DIR.parent / "datasets"
    MODEL_ROOT: Path = BASE_DIR / "app" / "ml" / "trained_models"
    TEMP_APK_DIR: Path = BASE_DIR / "app" / "tmp_apks"  # deleted after analysis
    MAX_APK_SIZE_BYTES: int = int(os.getenv("MAX_APK_SIZE_BYTES", str(500 * 1024 * 1024)))  # 500 MB max
    MAX_DOWNLOAD_SECONDS: int = int(os.getenv("MAX_DOWNLOAD_SECONDS", "300"))  # 5 minutes

    # --- JWT Settings ---
    SECRET_KEY: str = os.getenv("SECRET_KEY", "your-secret-key-change-this-in-production")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    ADMIN_USERNAME: str = os.getenv("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD: str = os.getenv("ADMIN_PASSWORD", "admin123")
    DESIGNATED_ADMIN_EMAIL: str = os.getenv("DESIGNATED_ADMIN_EMAIL", "")
    CORS_ORIGINS: str = os.getenv(
        "CORS_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3001,http://127.0.0.1:3001,http://localhost:5173,http://127.0.0.1:5173",
    )

    # --- Google OAuth 2.0 ---
    GOOGLE_CLIENT_ID: str = os.getenv("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET: str = os.getenv("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_REDIRECT_URI: str = os.getenv(
        "GOOGLE_REDIRECT_URI", "http://localhost:8000/api/auth/google/callback"
    )
    FRONTEND_URL: str = os.getenv("FRONTEND_URL", "http://localhost:3000")

    # --- Email Delivery (SMTP) ---
    SMTP_HOST: str = os.getenv("SMTP_HOST", "smtp.gmail.com")
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USER: str = os.getenv("SMTP_USER", "")
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "")
    SMTP_FROM_EMAIL: str = os.getenv("SMTP_FROM_EMAIL", "")

    # --- AI Copilot / LLM ---
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

    # --- Optional Custom Threat Intelligence Paths ---
    DISPOSABLE_DOMAINS_PATH: str = ""
    URLHAUS_PATH: str = ""
    TARGET_BRANDS_PATH: str = ""

    # --- Risk thresholds (overall 0-100 score) ---
    RISK_SAFE_MAX: int = 39
    RISK_SUSPICIOUS_MAX: int = 69
    # >= 70 -> Fraudulent / High-Critical Risk

    # --- Threat Intelligence & Security Feeds Configuration ---
    TRUSTED_HOST_ALLOWLIST: str = os.getenv(
        "TRUSTED_HOST_ALLOWLIST",
        "github.com,raw.githubusercontent.com,gitlab.com,"
        "google.com,drive.google.com,googleapis.com,gstatic.com,android.com,googleusercontent.com,"
        "microsoft.com,azure.com,windows.net,office.com,"
        "apple.com,icloud.com,"
        "amazon.com,amazonaws.com,cloudfront.net,"
        "cloudflare.com,fastly.net,akamai.net,akamaized.net,"
        "facebook.com,fbcdn.net,meta.com,whatsapp.com,instagram.com,"
        "twitter.com,twimg.com,x.com,"
        "discord.com,cdn.discordapp.com,slack.com,"
        "dropbox.com,box.com,onedrive.live.com,"
        "w3.org,schema.org,apache.org,mozilla.org"
    )

    SUSPICIOUS_REDIRECT_DOMAINS: str = os.getenv(
        "SUSPICIOUS_REDIRECT_DOMAINS",
        "t.me,telegram.me,bit.ly,tinyurl.com,wa.me,is.gd,cutt.ly,rb.gy"
    )

    @property
    def trusted_hosts(self) -> set:
        return {h.strip().lower() for h in self.TRUSTED_HOST_ALLOWLIST.split(",") if h.strip()}

    @property
    def suspicious_redirect_hosts(self) -> set:
        return {h.strip().lower() for h in self.SUSPICIOUS_REDIRECT_DOMAINS.split(",") if h.strip()}

    def is_trusted_host(self, host: str) -> bool:
        h = str(host or "").strip().lower()
        if not h:
            return False
        trusted = self.trusted_hosts
        return h in trusted or any(h.endswith("." + th) for th in trusted)

    def is_suspicious_redirect(self, url: str) -> bool:
        u = str(url or "").strip().lower()
        if not u:
            return False
        parsed = urlparse(u if "://" in u else f"http://{u}")
        host = (parsed.hostname or "").strip().lower()
        if not host:
            return False
        return any(host == r or host.endswith("." + r) for r in self.suspicious_redirect_hosts)

    @property
    def disposable_domains_path(self) -> Path:
        custom = self.DISPOSABLE_DOMAINS_PATH or os.getenv("DISPOSABLE_DOMAINS_PATH")
        return Path(custom) if custom else self.DATASET_ROOT / "metadata" / "raw" / "disposable_email_domains.txt"

    @property
    def urlhaus_path(self) -> Path:
        custom = self.URLHAUS_PATH or os.getenv("URLHAUS_PATH")
        return Path(custom) if custom else self.DATASET_ROOT / "apk_static" / "raw" / "urlhaus_malicious_urls.csv"

    @property
    def target_brands_path(self) -> Path:
        custom = self.TARGET_BRANDS_PATH or os.getenv("TARGET_BRANDS_PATH")
        return Path(custom) if custom else self.DATASET_ROOT / "icons" / "processed" / "target_brands.json"

    # --- Module weights used by the fallback rule-based fusion
    # (used only when no trained ML classifier is available yet) ---
    MODULE_WEIGHTS: dict = {
        "permission_risk": 0.20,
        "review_risk": 0.15,
        "apk_static_risk": 0.20,
        "icon_similarity_risk": 0.15,
        "certificate_risk": 0.15,
        "developer_risk": 0.10,
        "metadata_risk": 0.05,
    }

    class Config:
        env_file = ".env"


settings = Settings()

# Ensure runtime dirs exist
settings.MODEL_ROOT.mkdir(parents=True, exist_ok=True)
settings.TEMP_APK_DIR.mkdir(parents=True, exist_ok=True)
