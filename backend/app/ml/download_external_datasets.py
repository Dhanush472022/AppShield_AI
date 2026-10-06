"""
Automated Downloader & Ingestor for External Cybersecurity Datasets:
1. KronoDroid Emulator (GitHub: aleguma/kronodroid) - 63,991 API & System Call Samples
2. KronoDroid Real Device (GitHub: aleguma/kronodroid) - 78,137 Real Device Hardware & API Samples
3. MH-100K (Hugging Face: hendriow/mh100k) - 24,417 Dalvik API Names & Features
4. Modern Fake Reviews (Hugging Face: Flowerly/modern-fake-reviews) - 32,339 AI/Bot vs Human Reviews
5. Fake Reviews Benchmark (Hugging Face: theArijitDas/Fake-Reviews-Dataset) - 40,526 Labeled Reviews
"""
import io
import zipfile
import logging
from pathlib import Path
import httpx
import pandas as pd
from app.config import settings

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

HEADERS = {"User-Agent": "AppShield-AI-Dataset-Downloader/1.0"}

def download_kronodroid_dataset():
    """
    Downloads KronoDroid legitimate and malware emulator API/system call datasets from GitHub.
    Combines them into datasets/apk_static/raw/apk_static_kronodroid_api_dataset.csv
    """
    out_dir = settings.DATASET_ROOT / "apk_static" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "apk_static_kronodroid_api_dataset.csv"

    if out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"1/5 KronoDroid emulator dataset already exists at {out_file}")
        return True

    logger.info("1/5 Downloading KronoDroid emulator datasets from GitHub...")
    malware_url = "https://raw.githubusercontent.com/aleguma/kronodroid/master/emulator/emu_malware_v1.zip"
    legit_url = "https://raw.githubusercontent.com/aleguma/kronodroid/master/emulator/emu_legitimate_v1.zip"

    try:
        r_mal = httpx.get(malware_url, headers=HEADERS, timeout=90, follow_redirects=True)
        z_mal = zipfile.ZipFile(io.BytesIO(r_mal.content))
        df_mal = pd.read_csv(z_mal.open(z_mal.namelist()[0]))
        df_mal["label"] = 1
        logger.info(f"Loaded {len(df_mal)} KronoDroid emulator malware samples.")

        r_legit = httpx.get(legit_url, headers=HEADERS, timeout=90, follow_redirects=True)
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

def download_kronodroid_real_device_dataset():
    """
    Downloads KronoDroid legitimate and malware real-device datasets from GitHub.
    Combines them into datasets/apk_static/raw/apk_static_kronodroid_real_device_dataset.csv
    """
    out_dir = settings.DATASET_ROOT / "apk_static" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "apk_static_kronodroid_real_device_dataset.csv"

    if out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"2/5 KronoDroid real device dataset already exists at {out_file}")
        return True

    logger.info("2/5 Downloading KronoDroid real device datasets from GitHub...")
    malware_url = "https://raw.githubusercontent.com/aleguma/kronodroid/master/real_device/real_malware_v1.zip"
    legit_url = "https://raw.githubusercontent.com/aleguma/kronodroid/master/real_device/real_legitimate_v1.zip"

    try:
        r_mal = httpx.get(malware_url, headers=HEADERS, timeout=120, follow_redirects=True)
        z_mal = zipfile.ZipFile(io.BytesIO(r_mal.content))
        df_mal = pd.read_csv(z_mal.open(z_mal.namelist()[0]))
        df_mal["label"] = 1
        logger.info(f"Loaded {len(df_mal)} KronoDroid real-device malware samples.")

        r_legit = httpx.get(legit_url, headers=HEADERS, timeout=120, follow_redirects=True)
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

def download_mh100k_apis():
    """
    Downloads MH-100K 24,417 Dalvik API calls list from Hugging Face.
    Saves to datasets/apk_static/raw/apk_static_mh100k_features.csv
    """
    out_dir = settings.DATASET_ROOT / "apk_static" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "apk_static_mh100k_features.csv"

    if out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"3/5 MH-100K feature names already exists at {out_file}")
        return True

    logger.info("3/5 Downloading MH-100K Dalvik API names from Hugging Face...")
    url = "https://huggingface.co/datasets/hendriow/mh100k/raw/main/feature_names.csv"
    try:
        r = httpx.get(url, headers=HEADERS, timeout=45, follow_redirects=True)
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

def download_modern_fake_reviews():
    """
    Downloads Flowerly/modern-fake-reviews from Hugging Face (Parquet).
    Converts and saves as CSV to datasets/reviews/raw/reviews_modern_fake_reviews_huggingface.csv
    """
    out_dir = settings.DATASET_ROOT / "reviews" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "reviews_modern_fake_reviews_huggingface.csv"

    if out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"4/5 Modern Fake Reviews already exists at {out_file}")
        return True

    logger.info("4/5 Downloading Modern Fake Reviews dataset from Hugging Face...")
    url = "https://huggingface.co/datasets/Flowerly/modern-fake-reviews/resolve/main/data/train-00000-of-00001.parquet"
    try:
        r = httpx.get(url, headers=HEADERS, timeout=60, follow_redirects=True)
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

def download_benchmark_40k_fake_reviews():
    """
    Downloads the standard 40,526 Fake Reviews benchmark dataset from Hugging Face (theArijitDas/Fake-Reviews-Dataset).
    Converts and saves as CSV to datasets/reviews/raw/reviews_benchmark_40k_dataset.csv
    """
    out_dir = settings.DATASET_ROOT / "reviews" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "reviews_benchmark_40k_dataset.csv"

    if out_file.exists() and out_file.stat().st_size > 1000:
        logger.info(f"5/5 Fake Reviews Benchmark dataset already exists at {out_file}")
        return True

    logger.info("5/5 Downloading Benchmark 40K Fake Reviews dataset from Hugging Face...")
    url = "https://huggingface.co/datasets/theArijitDas/Fake-Reviews-Dataset/resolve/main/data/train-00000-of-00001.parquet"
    try:
        r = httpx.get(url, headers=HEADERS, timeout=90, follow_redirects=True)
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

def run_all_downloads():
    s1 = download_kronodroid_dataset()
    s2 = download_kronodroid_real_device_dataset()
    s3 = download_mh100k_apis()
    s4 = download_modern_fake_reviews()
    s5 = download_benchmark_40k_fake_reviews()
    logger.info(
        f"All downloads finished: "
        f"KronoDroidEmu={s1}, KronoDroidReal={s2}, MH-100K={s3}, "
        f"ModernReviews={s4}, Benchmark40kReviews={s5}"
    )

if __name__ == "__main__":
    run_all_downloads()
