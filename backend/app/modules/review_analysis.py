"""
Module 2: Review Analysis (Fake/Spam review + Sentiment).

Classifier path:
- A learned TF-IDF + LogisticRegression fake-review model trained from the
  local review dataset, with heuristic fallback when no dataset is available.
"""
from collections import Counter
from functools import lru_cache
import re
import threading
from typing import Any, Dict, List, Optional, Tuple

from app.config import settings

FAKE_REVIEW_MODEL_PATH = settings.DATASET_ROOT / "reviews" / "processed" / "fake_review_model.joblib"
POSITIVE_WORDS = {
    "great", "good", "love", "excellent", "awesome", "best", "amazing", "fast",
    "clean", "useful", "helpful", "superb", "fantastic", "perfect", "smooth", "nice"
}
NEGATIVE_WORDS = {
    "fake", "scam", "fraud", "virus", "malware", "terrible", "worst", "slow",
    "crash", "crashes", "crashing", "bug", "broken", "horrible", "hate", "stole",
    "steals", "thief", "useless", "garbage", "ad", "ads", "popup", "popups", "drain"
}

GENERIC_SPAM_PHRASES = [
    "best app ever",
    "very nice app",
    "good app",
    "nice",
    "excellent app",
    "five star",
    "amazing app must download",
    "works great",
]


_REVIEW_MODEL_LOCK = threading.RLock()
_POS_WORDS_REGEX = re.compile(
    r"\b(?:" + "|".join(re.escape(w) for w in sorted(POSITIVE_WORDS)) + r")\b"
)
_NEG_WORDS_REGEX = re.compile(
    r"\b(?:" + "|".join(re.escape(w) for w in sorted(NEGATIVE_WORDS)) + r")\b"
)


def _normalize(text: Optional[str]) -> str:
    return re.sub(r"\s+", " ", str(text or "").lower().strip())


def _find_column(columns: List[str], candidates: List[str]) -> Optional[str]:
    lowered = {col.lower(): col for col in columns}
    for candidate in candidates:
        if candidate in lowered:
            return lowered[candidate]
    return None


def _is_fake_label(value) -> bool:
    if value is None:
        return False
    normalized = str(value).strip().lower()
    return normalized in {"cg", "fake", "deceptive", "spam", "1", "fraudulent"}




@lru_cache(maxsize=1)
def _load_fake_review_model() -> Optional[Any]:
    with _REVIEW_MODEL_LOCK:
        if FAKE_REVIEW_MODEL_PATH.exists():
            try:
                import joblib
                return joblib.load(FAKE_REVIEW_MODEL_PATH)
            except Exception:
                pass

    review_dirs = [settings.DATASET_ROOT / "reviews" / "raw", settings.DATASET_ROOT / "reviews" / "processed"]
    csv_paths = [p for d in review_dirs if d.exists() for p in d.glob("*.csv") if p.is_file()]
    if not csv_paths:
        return None

    import csv
    import joblib
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline

    training_texts: List[str] = []
    training_labels: List[int] = []

    for path in csv_paths:
        try:
            with path.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
                reader = csv.DictReader(fh)
                if not reader.fieldnames:
                    continue
                text_col = _find_column(list(reader.fieldnames), ["text_", "text", "review_text", "content", "review"])
                label_col = _find_column(list(reader.fieldnames), ["label", "class", "is_fake"])
                if not text_col or not label_col:
                    continue

                count = 0
                for row in reader:
                    raw_text = row.get(text_col)
                    raw_label = row.get(label_col)
                    if raw_text is None or raw_label is None or str(raw_text).strip() == "":
                        continue
                    count += 1
                    if count > 20000:
                        break
                    text = _normalize(str(raw_text))
                    if len(text) < 3:
                        continue
                    training_texts.append(text)
                    training_labels.append(1 if _is_fake_label(raw_label) else 0)
        except Exception:
            continue

    if len(training_texts) < 100 or len(set(training_labels)) < 2:
        return None

    model = Pipeline(
        steps=[
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=20000)),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced")),
        ]
    )
    model.fit(training_texts, training_labels)
    try:
        FAKE_REVIEW_MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(model, FAKE_REVIEW_MODEL_PATH)
    except Exception:
        pass
    return model


def _score_reviews_with_model(texts: List[str]) -> Optional[List[float]]:
    try:
        model = _load_fake_review_model()
        if model is None:
            return None

        probabilities = model.predict_proba(texts)
        return [float(row[1]) for row in probabilities]
    except Exception:
        return None


def _heuristic_fake_scores(texts: List[str]) -> List[float]:
    counts = Counter(texts)
    duplicate_score_map = {
        text: min(1.0, 0.35 + 0.15 * (count - 1)) if count > 1 else 0.0
        for text, count in counts.items()
    }
    scores = []
    for text in texts:
        generic_score = 0.45 if any(phrase in text for phrase in GENERIC_SPAM_PHRASES) else 0.0
        scores.append(min(1.0, duplicate_score_map[text] + generic_score))
    return scores


def _sentiment_summary(reviews: List[Dict]) -> Tuple[Optional[float], Optional[str]]:
    if not reviews:
        return None, None

    positive_count = 0
    total = len(reviews)
    for r in reviews:
        if not isinstance(r, dict):
            continue
        raw_rating = r.get("rating")
        rating = raw_rating if isinstance(raw_rating, (int, float)) and not isinstance(raw_rating, bool) else 3
        text = _normalize(r.get("text"))
        pos_hits = len(_POS_WORDS_REGEX.findall(text))
        neg_hits = len(_NEG_WORDS_REGEX.findall(text))
        if rating >= 4:
            positive_count += 1
        elif rating <= 2:
            pass
        else:
            if pos_hits >= neg_hits:
                positive_count += 1

    positive_ratio = round(positive_count / max(total, 1), 4)
    label = "positive" if positive_ratio >= 0.5 else "negative"
    return positive_ratio, label


def analyze_reviews(reviews: List[Dict]) -> Dict:
    """
    reviews: list of {"text": str, "rating": int, "date": str, "author": str}
    """
    if not reviews:
        return {
            "module": "review_analysis",
            "score": 0.3,
            "fake_review_ratio": None,
            "reasons": ["No reviews available to analyze — defaulting to moderate uncertainty score."],
        }

    texts = [_normalize(r.get("text")) for r in reviews if isinstance(r, dict) and _normalize(r.get("text"))]
    if not texts:
        return {
            "module": "review_analysis",
            "score": 0.3,
            "fake_review_ratio": None,
            "reasons": ["Reviews were present but contained no usable text."],
        }

    duplicate_ratio = 1 - (len(set(texts)) / len(texts))
    ratings = [
        r.get("rating")
        if isinstance(r, dict) and isinstance(r.get("rating"), (int, float)) and not isinstance(r.get("rating"), bool)
        else 3
        for r in reviews
    ]
    five_star_ratio = sum(1 for rating in ratings if rating == 5) / max(len(ratings), 1)
    burst_penalty = 0.2 if five_star_ratio > 0.9 else 0.0

    model_scores = _score_reviews_with_model(texts)
    fake_scores = model_scores if model_scores is not None else _heuristic_fake_scores(texts)

    fake_ratio = sum(1 for score in fake_scores if score >= 0.6) / len(fake_scores)
    average_fake_score = sum(fake_scores) / len(fake_scores)
    sentiment_ratio, sentiment_label = _sentiment_summary(reviews)

    # Fake review ratio is the primary indicator of astroturfing / bot activity
    score = min(
        1.0,
        fake_ratio * 0.55 + average_fake_score * 0.30 + duplicate_ratio * 0.15 + burst_penalty,
    )
    if sentiment_ratio is not None and sentiment_ratio >= 0.85 and fake_ratio <= 0.10:
        score = min(score, 0.18)

    reasons = []
    if fake_ratio <= 0.10:
        reasons.append(
            f"Reviews appear genuine ({round((1 - fake_ratio) * 100)}% authentic feedback with minimal spam)."
        )
    else:
        reasons.append(
            f"{round(fake_ratio * 100)}% of reviews were classified as likely fake or spam."
        )

    if model_scores is not None:
        reasons.append("The fake-review score was generated by a classifier trained from the local review dataset.")
    else:
        reasons.append("A heuristic fallback was used because no trained fake-review model was available.")
    if burst_penalty:
        reasons.append("Unnatural rating burst detected (majority 5-star reviews).")
    if sentiment_ratio is not None and sentiment_label is not None:
        reasons.append(
            f"Sentiment sampling found the review set to be mostly {sentiment_label} "
            f"({round(sentiment_ratio * 100)}% positive)."
        )

    return {
        "module": "review_analysis",
        "score": round(score, 4),
        "fake_review_ratio": round(fake_ratio, 4),
        "reviews_analyzed": len(texts),
        "average_fake_score": round(float(average_fake_score), 4),
        "reasons": reasons,
    }
