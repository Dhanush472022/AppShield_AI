"""
Module 7: Screenshot Analysis
Compares submitted screenshots against a trusted-screenshot reference set to
detect cloned UI, phishing screens, or fake login pages using perceptual
hashing (swap for a fine-tuned CNN/CLIP classifier in production).
"""
from typing import Dict, List, Optional
import io
import threading
import numpy as np
from PIL import Image
from pathlib import Path

from app.modules.icon_similarity import _dct2_32

try:
    from app.config import settings
    DATASET_ROOT = settings.DATASET_ROOT
except ImportError:
    DATASET_ROOT = Path(__file__).resolve().parent.parent.parent.parent / "datasets"


def get_phash(image_bytes: bytes) -> Optional[str]:
    try:
        # Load image with PIL and compute 64-bit DCT perceptual hash via NumPy
        with Image.open(io.BytesIO(image_bytes)) as raw:
            img_resized = raw.convert("L").resize((32, 32), Image.Resampling.BOX)
            dct = _dct2_32(np.asarray(img_resized, dtype=np.float32))
        dct_low = dct[:8, :8]
        median = np.median(dct_low)
        phash = ["1" if dct_low[i, j] > median else "0" for i in range(8) for j in range(8)]
        return hex(int("".join(phash), 2))[2:].zfill(16)
    except Exception:
        return None


def hamming_distance(hash1: str, hash2: str) -> int:
    # Enforce 64-bit pHash length parity
    if len(hash1) != 16 or len(hash2) != 16:
        return 64
    bin1 = bin(int(hash1, 16))[2:].zfill(64)
    bin2 = bin(int(hash2, 16))[2:].zfill(64)
    return sum(c1 != c2 for c1, c2 in zip(bin1, bin2))


def load_trusted_screenshot_db() -> List[str]:
    trusted_hashes = []
    screenshot_dir = DATASET_ROOT / "screenshots" / "raw"
    if screenshot_dir.exists():
        for img_path in screenshot_dir.glob("*"):
            if img_path.suffix.lower() in [".png", ".jpg", ".jpeg", ".webp"]:
                try:
                    img_bytes = img_path.read_bytes()
                    phash = get_phash(img_bytes)
                    if phash:
                        trusted_hashes.append(phash)
                except Exception:
                    continue
    return trusted_hashes


_trusted_hashes_lock = threading.RLock()
_trusted_hashes: Optional[List[str]] = None


def analyze_screenshots(screenshots: List[bytes], trusted_hashes: Optional[List[str]] = None) -> Dict:
    global _trusted_hashes
    if trusted_hashes is None:
        with _trusted_hashes_lock:
            if _trusted_hashes is None:
                _trusted_hashes = load_trusted_screenshot_db()
            trusted_hashes = _trusted_hashes

    hashes = [h for h in (get_phash(s) for s in screenshots) if h]

    clone_hits = 0
    for h in hashes:
        for trusted_h in trusted_hashes:
            dist = hamming_distance(h, trusted_h)
            if dist < 10:  # Threshold for near-duplicate
                clone_hits += 1
                break

    clone_ratio = clone_hits / max(len(hashes), 1)

    risk = min(1.0, clone_ratio * 0.8)
    reasons = []
    if clone_hits:
        reasons.append(f"{clone_hits} screenshot(s) closely match a known app's UI — possible cloned interface.")
    else:
        reasons.append("Screenshots do not closely resemble known phishing/clone templates.")

    return {
        "module": "screenshot_analysis",
        "score": round(risk, 4),
        "screenshots_analyzed": len(hashes),
        "reference_count": len(trusted_hashes),
        "reasons": reasons,
    }
