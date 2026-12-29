"""
Module 6: Icon Similarity (counterfeit / clone detection).
Uses robust multi-modal visual descriptors:
  1. Difference Hash (dHash - 64 bits): captures horizontal brightness transitions.
  2. Perceptual Hash (pHash - 64 bits): DCT low-frequency structural fingerprint.
  3. Normalized 3D HSV Color Histogram (512 bins, L2-normalized).
  4. Gradient Orientation Histogram (Sobel HOG-like, 8 bins on edge contours, L2-normalized).

Clone detection enforces dual structural + chromatic alignment to prevent false positives
between unrelated apps that happen to share palette hues or edge densities.
"""
from functools import lru_cache
from pathlib import Path
from typing import Dict, Optional, Tuple
import hashlib
import io
import threading

import numpy as np
import joblib
from PIL import Image

from app.config import settings

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
CACHE_PATH = settings.DATASET_ROOT / "icons" / "processed" / "icon_embeddings.cache"
ALGO_VERSION = "v3_pil_multimodal_648"


def _build_dct_matrix(n: int = 32) -> np.ndarray:
    k = np.arange(n, dtype=np.float32)[:, None]
    x = np.arange(n, dtype=np.float32)[None, :]
    mat = np.cos(np.pi * (2.0 * x + 1.0) * k / (2.0 * n))
    mat[0, :] *= np.sqrt(1.0 / n)
    mat[1:, :] *= np.sqrt(2.0 / n)
    return mat


_DCT32 = _build_dct_matrix(32)


def _dct2_32(arr: np.ndarray) -> np.ndarray:
    return (_DCT32 @ arr.astype(np.float32)) @ _DCT32.T


def extract_icon_embedding(image_bytes: bytes) -> np.ndarray:
    """
    Extracts a 648-dimensional multimodal feature vector using Pillow + NumPy:
      [0:64]    dHash binary fingerprint (0.0 or 1.0)
      [64:128]  pHash DCT binary fingerprint (0.0 or 1.0)
      [128:640] HSV 8x8x8 color histogram (L2 unit vector)
      [640:648] Sobel edge gradient orientation histogram (L2 unit vector)
    """
    try:
        with Image.open(io.BytesIO(image_bytes)) as pil_img:
            rgb_img = pil_img.convert("RGB").resize((224, 224), Image.Resampling.BILINEAR)
            gray_img = rgb_img.convert("L")
            gray = np.asarray(gray_img, dtype=np.float32)

            # 1. dHash (64-bit difference hash)
            d_resized = np.asarray(gray_img.resize((9, 8), Image.Resampling.BILINEAR), dtype=np.float32)
            dhash = (d_resized[:, 1:] > d_resized[:, :-1]).flatten().astype(np.float32)

            # 2. pHash (64-bit DCT perceptual hash)
            p_resized = np.asarray(gray_img.resize((32, 32), Image.Resampling.BOX), dtype=np.float32)
            dct = _dct2_32(p_resized)
            dct_low = dct[:8, :8]
            phash = (dct_low > np.median(dct_low)).flatten().astype(np.float32)

            # 3. HSV Color Histogram (512 bins, independently L2 normalized)
            hsv = np.asarray(rgb_img.convert("HSV"), dtype=np.float32).reshape(-1, 3)
            color_hist, _ = np.histogramdd(
                hsv,
                bins=(8, 8, 8),
                range=((0.0, 256.0), (0.0, 256.0), (0.0, 256.0)),
            )
            color_hist = color_hist.flatten()
            color_vec = (color_hist / (np.linalg.norm(color_hist) + 1e-8)).astype(np.float32)

        # 4. Gradient Orientation Histogram (3x3 Sobel via NumPy, 8 bins, L2 normalized)
        p = np.pad(gray, 1, mode="edge")
        gx = (
            (p[:-2, 2:] + 2.0 * p[1:-1, 2:] + p[2:, 2:])
            - (p[:-2, :-2] + 2.0 * p[1:-1, :-2] + p[2:, :-2])
        )
        gy = (
            (p[2:, :-2] + 2.0 * p[2:, 1:-1] + p[2:, 2:])
            - (p[:-2, :-2] + 2.0 * p[:-2, 1:-1] + p[:-2, 2:])
        )
        mag = np.hypot(gx, gy)
        ang = np.degrees(np.arctan2(gy, gx)) % 180.0
        edge_mask = mag > 30.0
        if np.any(edge_mask):
            grad_hist, _ = np.histogram(ang[edge_mask], bins=8, range=(0, 180), weights=mag[edge_mask])
            grad_vec = (grad_hist / (np.linalg.norm(grad_hist) + 1e-8)).astype(np.float32)
        else:
            grad_vec = np.zeros(8, dtype=np.float32)

        vector = np.concatenate([dhash, phash, color_vec, grad_vec])
        return vector.astype(np.float32)
    except Exception:
        return np.zeros(648, dtype=np.float32)


def get_embedding(image_bytes: bytes) -> np.ndarray:
    return extract_icon_embedding(image_bytes)


def compare_multimodal_embeddings(q: np.ndarray, r: np.ndarray) -> Tuple[float, float, float]:
    """
    Computes composite similarity with structural + color dual-gating.
    Returns: (composite_sim, structural_sim, color_sim)
    """
    if len(q) < 648 or len(r) < 648:
        return 0.0, 0.0, 0.0

    # Structural agreement (Hamming distance on perceptual & difference hashes)
    d_sim = 1.0 - (np.count_nonzero((q[0:64] > 0.5) != (r[0:64] > 0.5)) / 64.0)
    p_sim = 1.0 - (np.count_nonzero((q[64:128] > 0.5) != (r[64:128] > 0.5)) / 64.0)
    struct_sim = float((d_sim + p_sim) / 2.0)

    # Chromatic & gradient alignment
    color_sim = float(np.dot(q[128:640], r[128:640]))
    grad_sim = float(np.dot(q[640:648], r[640:648]))

    # An icon is only a counterfeit candidate if BOTH structural shape AND color align
    if struct_sim < 0.75 or color_sim < 0.65:
        # Separate icons that merely share background tint or edge density
        composite = min(struct_sim, color_sim) * 0.70 + (struct_sim + color_sim) * 0.15
    else:
        # Authentic twin or clone: high structure and high color similarity
        composite = (struct_sim * 0.50) + (color_sim * 0.40) + (grad_sim * 0.10)

    return float(max(0.0, min(1.0, composite))), float(struct_sim), float(color_sim)


def cosine_similarity(a: np.ndarray, b: np.ndarray) -> float:
    """Backward compatibility helper."""
    comp, _, _ = compare_multimodal_embeddings(a, b)
    return comp


def _compute_dir_hash(icon_dir: Path) -> str:
    """Compute a hash of directory contents + sizes + algorithm version to invalidate cache when icons or algo change."""
    if not icon_dir.exists():
        return ""
    files = sorted([p for p in icon_dir.iterdir() if p.is_file() and p.suffix.lower() in IMAGE_EXTENSIONS])
    hash_obj = hashlib.md5(ALGO_VERSION.encode())
    for path in files:
        st = path.stat()
        hash_obj.update(path.name.encode())
        hash_obj.update(str(st.st_mtime).encode())
        hash_obj.update(str(st.st_size).encode())
    return hash_obj.hexdigest()


_ICON_DB_LOCK = threading.RLock()


@lru_cache(maxsize=1)
def load_trusted_icon_db() -> Dict[str, np.ndarray]:
    with _ICON_DB_LOCK:
        icon_dir = settings.DATASET_ROOT / "icons" / "raw"
        if not icon_dir.exists():
            return {}

        current_hash = _compute_dir_hash(icon_dir)
        if CACHE_PATH.exists():
            try:
                cached_data = joblib.load(CACHE_PATH)
                if cached_data.get("dir_hash") == current_hash and cached_data.get("algo_version") == ALGO_VERSION:
                    return cached_data.get("embeddings", {})
            except Exception:
                pass

        trusted_icon_db: Dict[str, np.ndarray] = {}
        for path in icon_dir.iterdir():
            if not path.is_file() or path.suffix.lower() not in IMAGE_EXTENSIONS:
                continue
            try:
                trusted_icon_db[path.stem] = get_embedding(path.read_bytes())
            except Exception:
                continue

        try:
            CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(
                {
                    "dir_hash": current_hash,
                    "algo_version": ALGO_VERSION,
                    "embeddings": trusted_icon_db,
                },
                CACHE_PATH,
            )
        except Exception:
            pass

        return trusted_icon_db


def _normalize_pkg_name(pkg: Optional[str]) -> str:
    if not pkg:
        return ""
    p = str(pkg).lower().strip()
    for ext in (".png", ".jpg", ".jpeg", ".webp"):
        if p.endswith(ext):
            p = p[:-len(ext)]
    return p


def _claimed_matches_reference(claimed_package_name: Optional[str], reference_label: Optional[str]) -> bool:
    if not claimed_package_name or not reference_label:
        return False
    claimed = _normalize_pkg_name(claimed_package_name)
    reference = _normalize_pkg_name(reference_label)
    return bool(claimed and reference and claimed == reference)


def analyze_icon(image_bytes: bytes, claimed_package_name: Optional[str] = None) -> Dict:
    trusted_icon_db = load_trusted_icon_db()
    query_vec = get_embedding(image_bytes)

    best_match: Optional[str] = None
    best_score = 0.0
    best_struct = 0.0
    best_color = 0.0
    is_match = False

    # Prefer authentic brand references over synthetic dataset samples so synthetic entries cannot mask clones
    brand_best = (None, 0.0, 0.0, 0.0)
    synth_best = (None, 0.0, 0.0, 0.0)

    for label, ref_vec in trusted_icon_db.items():
        comp_sim, struct_sim, color_sim = compare_multimodal_embeddings(query_vec, ref_vec)
        lbl_lower = str(label).lower()
        is_synth = "icon_logo_dataset" in lbl_lower or "dataset" in lbl_lower
        if is_synth:
            if comp_sim > synth_best[1]:
                synth_best = (label, comp_sim, struct_sim, color_sim)
        else:
            if comp_sim > brand_best[1]:
                brand_best = (label, comp_sim, struct_sim, color_sim)

    if brand_best[0] is not None:
        best_match, best_score, best_struct, best_color = brand_best
    elif synth_best[0] is not None:
        best_match, best_score, best_struct, best_color = synth_best

    reasons = []
    if not trusted_icon_db:
        risk = 0.05
        reasons.append("No trusted icon references are available yet, so icon similarity is inconclusive.")
    else:
        is_synthetic = "icon_logo_dataset" in str(best_match).lower() or "dataset" in str(best_match).lower()
        is_match = _claimed_matches_reference(claimed_package_name, best_match)

        # Clone criteria:
        # 1. High composite similarity (>= 0.88)
        # 2. Both structural geometry (>= 0.78) AND color distribution (>= 0.70) genuinely match
        # 3. Package ID does not match the authentic protected reference
        # 4. Not an internal synthetic test dataset entry
        is_clone = (
            bool(best_match)
            and not is_match
            and not is_synthetic
            and best_score >= 0.88
            and best_struct >= 0.78
            and best_color >= 0.70
        )

        if is_clone:
            risk = round(min(0.95, best_score * 0.90), 4)
            reasons.append(
                f"Icon is {round(best_score * 100)}% visually identical to protected reference '{best_match}', suggesting a clone."
            )
        elif is_match and best_score >= 0.85:
            # Genuine official application icon matching its own reference entry
            risk = 0.02
            reasons.append(
                f"Visual icon verified against authentic official reference for '{best_match}' ({round(best_score * 100)}% match)."
            )
        elif best_score >= 0.78 and not is_synthetic and not is_match:
            # Moderate partial similarity without definitive clone fingerprint
            risk = round(best_score * 0.20, 4)
            reasons.append(
                f"Icon exhibits partial visual similarity ({round(best_score * 100)}%) to protected reference '{best_match}'."
            )
        else:
            # Clean, distinct icon
            risk = 0.02
            reasons.append("Icon verified distinct against reference dataset (no counterfeit clone matches).")

    return {
        "module": "icon_similarity",
        "score": round(min(1.0, risk), 4),
        "best_match": best_match if (best_score >= 0.75 or is_match) else None,
        "similarity": round(best_score, 4),
        "reasons": reasons,
    }
