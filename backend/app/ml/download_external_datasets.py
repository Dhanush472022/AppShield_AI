"""
Automated Downloader & Ingestor for External Cybersecurity Datasets:
1. KronoDroid Emulator (GitHub: aleguma/kronodroid) - 63,991 API & System Call Samples
2. KronoDroid Real Device (GitHub: aleguma/kronodroid) - 78,137 Real Device Hardware & API Samples
3. MH-100K (Hugging Face: hendriow/mh100k) - 24,417 Dalvik API Names & Features
4. Modern Fake Reviews (Hugging Face: Flowerly/modern-fake-reviews) - 32,339 AI/Bot vs Human Reviews
5. Fake Reviews Benchmark (Hugging Face: theArijitDas/Fake-Reviews-Dataset) - 40,526 Labeled Reviews
6. Android Malware Permissions (Hugging Face: srimeenakshiks/Android-Malware-Dataset) - 29,332 Permission Vectors
7. Disposable & Temporary Email Domains (GitHub: disposable-email-domains) - 9,200+ Burner Domains
8. SMS Smishing & Phishing Corpus (UCI / PyCon ML Benchmark) - 5,574 Labeled Mobile Scam Texts
9. Abuse.ch URLhaus C2 & Malicious APK Payload Threat Feed - Real-Time Active Malware Endpoints
"""
import os
import io
import zipfile
import logging
from typing import Optional, Dict
import httpx
import pandas as pd
from app.config import settings

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

HEADERS = {"User-Agent": os.getenv("DATASET_DOWNLOAD_USER_AGENT", "AppShield-AI-Dataset-Downloader/1.0")}

# Dynamic external dataset feed sources registry (with environment variable overrides)
DATASET_DOWNLOAD_SOURCES: Dict[str, str] = {
    "kronodroid_emulator_malware": os.getenv(
        "KRONODROID_EMULATOR_MALWARE_URL",
        "https://raw.githubusercontent.com/aleguma/kronodroid/master/emulator/emu_malware_v1.zip",
    ),
    "kronodroid_emulator_legit": os.getenv(
        "KRONODROID_EMULATOR_LEGIT_URL",
        "https://raw.githubusercontent.com/aleguma/kronodroid/master/emulator/emu_legitimate_v1.zip",
    ),
    "kronodroid_real_device_malware": os.getenv(
        "KRONODROID_REAL_DEVICE_MALWARE_URL",
        "https://raw.githubusercontent.com/aleguma/kronodroid/master/real_device/real_malware_v1.zip",
    ),
    "kronodroid_real_device_legit": os.getenv(
        "KRONODROID_REAL_DEVICE_LEGIT_URL",
        "https://raw.githubusercontent.com/aleguma/kronodroid/master/real_device/real_legitimate_v1.zip",
    ),
    "mh100k_features": os.getenv(
        "MH100K_FEATURES_URL",
        "https://huggingface.co/datasets/hendriow/mh100k/raw/main/feature_names.csv",
    ),
    "modern_fake_reviews": os.getenv(
        "MODERN_FAKE_REVIEWS_URL",
        "https://huggingface.co/datasets/Flowerly/modern-fake-reviews/resolve/main/data/train-00000-of-00001.parquet",
    ),
    "benchmark_40k_reviews": os.getenv(
        "BENCHMARK_40K_REVIEWS_URL",
        "https://huggingface.co/datasets/theArijitDas/Fake-Reviews-Dataset/resolve/main/data/train-00000-of-00001.parquet",
    ),
    "android_malware_permissions": os.getenv(
        "ANDROID_MALWARE_PERMS_URL",
        "https://huggingface.co/datasets/srimeenakshiks/Android-Malware-Dataset/resolve/main/Android_Malware.csv",
    ),
    "disposable_email_domains": os.getenv(
        "DISPOSABLE_EMAIL_DOMAINS_URL",
        "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/master/disposable_email_blocklist.conf",
    ),
    "sms_phishing": os.getenv(
        "SMS_PHISHING_URL",
        "https://raw.githubusercontent.com/justmarkham/pycon-2016-tutorial/master/data/sms.tsv",
    ),
    "urlhaus_c2": os.getenv(
        "URLHAUS_C2_URL",
        "https://urlhaus.abuse.ch/downloads/csv_recent/",
    ),
}


def download_kronodroid_dataset(
    malware_url: Optional[str] = None,
    legit_url: Optional[str] = None,
    force: bool = False,
    timeout: float = 90.0,
) -> bool:
    """
    Downloads KronoDroid legitimate and malware emulator API/system call datasets from GitHub.
    Combines them into datasets/apk_static/raw/apk_static_kronodroid_api_dataset.csv
    """
    out_dir = settings.DATASET_ROOT / "apk_static" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "apk_static_kronodroid_api_dataset.csv"

    if not force and out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"1/9 KronoDroid emulator dataset already exists at {out_file}")
        return True

    logger.info("1/9 Downloading KronoDroid emulator datasets...")
    m_url = malware_url or DATASET_DOWNLOAD_SOURCES["kronodroid_emulator_malware"]
    l_url = legit_url or DATASET_DOWNLOAD_SOURCES["kronodroid_emulator_legit"]

    try:
        r_mal = httpx.get(m_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        z_mal = zipfile.ZipFile(io.BytesIO(r_mal.content))
        df_mal = pd.read_csv(z_mal.open(z_mal.namelist()[0]))
        df_mal["label"] = 1
        logger.info(f"Loaded {len(df_mal)} KronoDroid emulator malware samples.")

        r_legit = httpx.get(l_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        z_legit = zipfile.ZipFile(io.BytesIO(r_legit.content))
        df_legit = pd.read_csv(z_legit.open(z_legit.namelist()[0]))
        df_legit["label"] = 0
        logger.info(f"Loaded {len(df_legit)} KronoDroid emulator legitimate samples.")

        combined_df = pd.concat([df_legit, df_mal], ignore_index=True)
        combined_df.to_csv(out_file, index=False)
        logger.info(f"[SUCCESS] KronoDroid emulator saved: {len(combined_df)} samples to {out_file}")
        return True
    except Exception as e:
        logger.error(f"Failed to download KronoDroid emulator: {e}")
        return False


def download_kronodroid_real_device_dataset(
    malware_url: Optional[str] = None,
    legit_url: Optional[str] = None,
    force: bool = False,
    timeout: float = 120.0,
) -> bool:
    """
    Downloads KronoDroid legitimate and malware real-device datasets from GitHub.
    Combines them into datasets/apk_static/raw/apk_static_kronodroid_real_device_dataset.csv
    """
    out_dir = settings.DATASET_ROOT / "apk_static" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "apk_static_kronodroid_real_device_dataset.csv"

    if not force and out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"2/9 KronoDroid real device dataset already exists at {out_file}")
        return True

    logger.info("2/9 Downloading KronoDroid real device datasets...")
    m_url = malware_url or DATASET_DOWNLOAD_SOURCES["kronodroid_real_device_malware"]
    l_url = legit_url or DATASET_DOWNLOAD_SOURCES["kronodroid_real_device_legit"]

    try:
        r_mal = httpx.get(m_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        z_mal = zipfile.ZipFile(io.BytesIO(r_mal.content))
        df_mal = pd.read_csv(z_mal.open(z_mal.namelist()[0]))
        df_mal["label"] = 1
        logger.info(f"Loaded {len(df_mal)} KronoDroid real-device malware samples.")

        r_legit = httpx.get(l_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        z_legit = zipfile.ZipFile(io.BytesIO(r_legit.content))
        df_legit = pd.read_csv(z_legit.open(z_legit.namelist()[0]))
        df_legit["label"] = 0
        logger.info(f"Loaded {len(df_legit)} KronoDroid real-device legitimate samples.")

        combined_df = pd.concat([df_legit, df_mal], ignore_index=True)
        combined_df.to_csv(out_file, index=False)
        logger.info(f"[SUCCESS] KronoDroid real device saved: {len(combined_df)} samples to {out_file}")
        return True
    except Exception as e:
        logger.error(f"Failed to download KronoDroid real device: {e}")
        return False


def download_mh100k_apis(
    url: Optional[str] = None,
    force: bool = False,
    timeout: float = 45.0,
) -> bool:
    """
    Downloads MH-100K 24,417 Dalvik API calls list from Hugging Face.
    Saves to datasets/apk_static/raw/apk_static_mh100k_features.csv
    """
    out_dir = settings.DATASET_ROOT / "apk_static" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "apk_static_mh100k_features.csv"

    if not force and out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"3/9 MH-100K feature names already exists at {out_file}")
        return True

    target_url = url or DATASET_DOWNLOAD_SOURCES["mh100k_features"]
    logger.info("3/9 Downloading MH-100K Dalvik API names...")
    try:
        r = httpx.get(target_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        if r.status_code == 200:
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(r.text)
            logger.info(f"[SUCCESS] MH-100K features saved to {out_file}")
            return True
        else:
            logger.error(f"MH-100K returned status {r.status_code}")
            return False
    except Exception as e:
        logger.error(f"Failed to download MH-100K: {e}")
        return False


def download_modern_fake_reviews(
    url: Optional[str] = None,
    force: bool = False,
    timeout: float = 60.0,
) -> bool:
    """
    Downloads Flowerly/modern-fake-reviews from Hugging Face (Parquet).
    Converts and saves as CSV to datasets/reviews/raw/reviews_modern_fake_reviews_huggingface.csv
    """
    out_dir = settings.DATASET_ROOT / "reviews" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "reviews_modern_fake_reviews_huggingface.csv"

    if not force and out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"4/9 Modern Fake Reviews already exists at {out_file}")
        return True

    target_url = url or DATASET_DOWNLOAD_SOURCES["modern_fake_reviews"]
    logger.info("4/9 Downloading Modern Fake Reviews dataset...")
    try:
        r = httpx.get(target_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        if r.status_code == 200:
            df = pd.read_parquet(io.BytesIO(r.content))
            df.to_csv(out_file, index=False)
            logger.info(f"[SUCCESS] Modern Fake Reviews saved: {len(df)} samples to {out_file}")
            return True
        else:
            logger.error(f"Flowerly modern-fake-reviews returned status {r.status_code}")
            return False
    except Exception as e:
        logger.error(f"Failed to download modern fake reviews: {e}")
        return False


def download_benchmark_40k_fake_reviews(
    url: Optional[str] = None,
    force: bool = False,
    timeout: float = 90.0,
) -> bool:
    """
    Downloads the standard 40,526 Fake Reviews benchmark dataset from Hugging Face (theArijitDas/Fake-Reviews-Dataset).
    Converts and saves as CSV to datasets/reviews/raw/reviews_benchmark_40k_dataset.csv
    """
    out_dir = settings.DATASET_ROOT / "reviews" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "reviews_benchmark_40k_dataset.csv"

    if not force and out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"5/9 Fake Reviews Benchmark dataset already exists at {out_file}")
        return True

    target_url = url or DATASET_DOWNLOAD_SOURCES["benchmark_40k_reviews"]
    logger.info("5/9 Downloading Benchmark 40K Fake Reviews dataset...")
    try:
        r = httpx.get(target_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        if r.status_code == 200:
            df = pd.read_parquet(io.BytesIO(r.content))
            df.to_csv(out_file, index=False)
            logger.info(f"[SUCCESS] Benchmark 40k Fake Reviews saved: {len(df)} samples to {out_file}")
            return True
        else:
            logger.error(f"theArijitDas returned status {r.status_code}")
            return False
    except Exception as e:
        logger.error(f"Failed to download benchmark fake reviews: {e}")
        return False


def download_android_malware_permissions_dataset(
    url: Optional[str] = None,
    force: bool = False,
    timeout: float = 90.0,
) -> bool:
    """
    Downloads Android Malware & Benign Permissions Matrix (29,332 apps, 86 permissions)
    from Hugging Face (srimeenakshiks/Android-Malware-Dataset).
    Saves to datasets/permissions/raw/permissions_android_malware_29k_benchmark.csv
    """
    out_dir = settings.DATASET_ROOT / "permissions" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "permissions_android_malware_29k_benchmark.csv"

    if not force and out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"6/9 Android Malware Permissions 29k dataset already exists at {out_file}")
        return True

    target_url = url or DATASET_DOWNLOAD_SOURCES["android_malware_permissions"]
    logger.info("6/9 Downloading Android Malware 29k Permissions Matrix...")
    try:
        r = httpx.get(target_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        if r.status_code == 200:
            with open(out_file, "wb") as f:
                f.write(r.content)
            logger.info(f"[SUCCESS] Android Malware Permissions saved: {out_file} ({len(r.content)} bytes)")
            return True
        else:
            logger.error(f"Android Malware Permissions returned status {r.status_code}")
            return False
    except Exception as e:
        logger.error(f"Failed to download Android Malware Permissions: {e}")
        return False


def download_disposable_email_domains(
    url: Optional[str] = None,
    force: bool = False,
    timeout: float = 45.0,
) -> bool:
    """
    Downloads confirmed burner/disposable email domains blocklist (9,200+ domains)
    from GitHub (disposable-email-domains/disposable-email-domains).
    Saves to datasets/metadata/raw/disposable_email_domains.txt
    """
    out_dir = settings.DATASET_ROOT / "metadata" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = settings.disposable_domains_path

    if not force and out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"7/9 Disposable email domains blocklist already exists at {out_file}")
        return True

    target_url = url or DATASET_DOWNLOAD_SOURCES["disposable_email_domains"]
    logger.info("7/9 Downloading Disposable Email Domains Blocklist...")
    try:
        r = httpx.get(target_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        if r.status_code == 200:
            domains = [line.strip().lower() for line in r.text.splitlines() if line.strip() and not line.startswith("#")]
            with open(out_file, "w", encoding="utf-8") as f:
                f.write("\n".join(domains))
            logger.info(f"[SUCCESS] Disposable email domains saved: {len(domains)} domains to {out_file}")
            return True
        else:
            logger.error(f"Disposable email domains returned status {r.status_code}")
            return False
    except Exception as e:
        logger.error(f"Failed to download disposable email domains: {e}")
        return False


def download_sms_phishing_dataset(
    url: Optional[str] = None,
    force: bool = False,
    timeout: float = 45.0,
) -> bool:
    """
    Downloads UCI / PyCon SMS Phishing & Smishing benchmark dataset (5,574 labeled messages).
    Converts and saves as CSV to datasets/reviews/raw/sms_phishing_dataset.csv
    """
    out_dir = settings.DATASET_ROOT / "reviews" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "sms_phishing_dataset.csv"

    if not force and out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"8/9 SMS Phishing/Smishing dataset already exists at {out_file}")
        return True

    target_url = url or DATASET_DOWNLOAD_SOURCES["sms_phishing"]
    logger.info("8/9 Downloading SMS Phishing & Smishing dataset...")
    try:
        r = httpx.get(target_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        if r.status_code == 200:
            df = pd.read_csv(io.StringIO(r.text), sep="\t", names=["label", "message"])
            df.to_csv(out_file, index=False)
            logger.info(f"[SUCCESS] SMS Phishing saved: {len(df)} samples to {out_file}")
            return True
        else:
            logger.error(f"SMS Phishing returned status {r.status_code}")
            return False
    except Exception as e:
        logger.error(f"Failed to download SMS phishing dataset: {e}")
        return False


def download_urlhaus_c2_threat_feed(
    url: Optional[str] = None,
    force: bool = False,
    timeout: float = 60.0,
) -> bool:
    """
    Downloads active Command & Control (C2) and malicious payload delivery URLs
    from Abuse.ch URLhaus Threat Feed.
    Saves clean CSV to datasets/apk_static/raw/urlhaus_malicious_urls.csv
    """
    out_dir = settings.DATASET_ROOT / "apk_static" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = settings.urlhaus_path

    if not force and out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"9/9 Abuse.ch URLhaus threat feed already exists at {out_file}")
        return True

    target_url = url or DATASET_DOWNLOAD_SOURCES["urlhaus_c2"]
    logger.info("9/9 Downloading Abuse.ch URLhaus C2 & Malicious APK Payload Feed...")
    try:
        r = httpx.get(target_url, headers=HEADERS, timeout=timeout, follow_redirects=True)
        if r.status_code == 200:
            lines = [l for l in r.text.splitlines() if not l.startswith("#") and l.strip()]
            header = "id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
            content = header + "\n".join(lines)
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(content)
            logger.info(f"[SUCCESS] URLhaus threat feed saved: {len(lines)} active malicious URLs to {out_file}")
            return True
        else:
            logger.error(f"URLhaus threat feed returned status {r.status_code}")
            return False
    except Exception as e:
        logger.error(f"Failed to download URLhaus threat feed: {e}")
        return False


def run_all_downloads(force: bool = False):
    s1 = download_kronodroid_dataset(force=force)
    s2 = download_kronodroid_real_device_dataset(force=force)
    s3 = download_mh100k_apis(force=force)
    s4 = download_modern_fake_reviews(force=force)
    s5 = download_benchmark_40k_fake_reviews(force=force)
    s6 = download_android_malware_permissions_dataset(force=force)
    s7 = download_disposable_email_domains(force=force)
    s8 = download_sms_phishing_dataset(force=force)
    s9 = download_urlhaus_c2_threat_feed(force=force)
    logger.info(
        f"All 9 downloads finished: "
        f"KronoDroidEmu={s1}, KronoDroidReal={s2}, MH-100K={s3}, "
        f"ModernReviews={s4}, Benchmark40kReviews={s5}, "
        f"AndroidPerms29k={s6}, DisposableEmails={s7}, "
        f"SMSPhishing={s8}, URLhausC2={s9}"
    )


if __name__ == "__main__":
    run_all_downloads()
