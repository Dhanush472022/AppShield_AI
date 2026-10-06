"""
Trains the Fake & Fraudulent App Review NLP Classifier using:
1. Mobile App Store Fraud & Scam Dataset (datasets/reviews/processed/appstore_fraud_reviews.csv)
2. Kaggle Fake Reviews Benchmark (datasets/reviews/raw/reviews_kaggle_fake_reviews_*.csv)
Saves the trained pipeline to datasets/reviews/processed/fake_review_model.joblib
"""
import pandas as pd
import numpy as np
import joblib
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, accuracy_score
from app.config import settings
import re

def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", str(text).lower().strip())

def train_review_classifier():
    texts = []
    labels = []

    # 1. Load Mobile App Store Fraud Reviews
    mobile_csv = settings.DATASET_ROOT / "reviews" / "processed" / "appstore_fraud_reviews.csv"
    if mobile_csv.exists():
        df_mobile = pd.read_csv(mobile_csv)
        for _, row in df_mobile.iterrows():
            t = normalize_text(row["review_text"])
            if len(t) < 3:
                continue
            is_fake_or_fraud = 1 if row["label"] in ("FRAUD", "CG") else 0
            # Double weight mobile-specific app fraud reviews to ensure high sensitivity
            texts.extend([t, t])
            labels.extend([is_fake_or_fraud, is_fake_or_fraud])
        print(f"Loaded {len(df_mobile)} mobile app store fraud reviews (weighted).")

    # 2. Load Kaggle Benchmark Reviews (sample up to 25,000 rows for speed and balance)
    raw_dir = settings.DATASET_ROOT / "reviews" / "raw"
    for p in raw_dir.glob("*.csv"):
        try:
            df_raw = pd.read_csv(p)
            text_col = "text_" if "text_" in df_raw.columns else "text"
            label_col = "label" if "label" in df_raw.columns else "is_fake"
            if text_col in df_raw.columns and label_col in df_raw.columns:
                sample = df_raw[[text_col, label_col]].dropna().sample(n=min(25000, len(df_raw)), random_state=42)
                for _, row in sample.iterrows():
                    t = normalize_text(row[text_col])
                    if len(t) < 4:
                        continue
                    lbl = 1 if str(row[label_col]).strip().upper() in ("CG", "FAKE", "1") else 0
                    texts.append(t)
                    labels.append(lbl)
                print(f"Loaded {len(sample)} benchmark reviews from {p.name}.")
        except Exception as e:
            print(f"Error loading {p.name}: {e}")

    print(f"Total training texts: {len(texts)} (Class 1: {sum(labels)}, Class 0: {len(labels) - sum(labels)})")

    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(max_features=15000, ngram_range=(1, 2), min_df=2)),
        ("clf", LogisticRegression(C=1.5, max_iter=400, solver="lbfgs", random_state=42))
    ])

    pipeline.fit(texts, labels)
    preds = pipeline.predict(texts[:5000])
    acc = accuracy_score(labels[:5000], preds)
    print(f"Training accuracy sample: {acc * 100:.2f}%")

    # Save to processed directory
    out_file = settings.DATASET_ROOT / "reviews" / "processed" / "fake_review_model.joblib"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, out_file)
    print(f"Saved optimized review fraud model to {out_file}")

if __name__ == "__main__":
    train_review_classifier()
