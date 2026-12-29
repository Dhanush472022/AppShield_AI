"""
Training & benchmarking script.
Authoritative model: Random Forest Classifier (150-tree bagging ensemble).
Trains Random Forest on the fused-feature dataset and saves to /app/ml/trained_models/random_forest.joblib.
"""
import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix,
)
from sklearn.preprocessing import label_binarize

from app.fusion.fusion_engine import FEATURE_ORDER
from app.config import settings

MODEL_ROOT = settings.MODEL_ROOT


def evaluate(model, X_test, y_test, classes_list) -> dict:
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)

    if len(classes_list) <= 2:
        roc_auc = round(float(roc_auc_score(y_test, y_proba[:, 1])), 4) if len(classes_list) == 2 else 0.0
    else:
        y_test_bin = label_binarize(y_test, classes=classes_list)
        roc_auc = round(float(roc_auc_score(y_test_bin, y_proba, multi_class="ovr")), 4)

    return {
        "accuracy": round(accuracy_score(y_test, y_pred) * 100, 2),
        "precision": round(precision_score(y_test, y_pred, average="weighted", zero_division=0) * 100, 2),
        "recall": round(recall_score(y_test, y_pred, average="weighted", zero_division=0) * 100, 2),
        "f1_score": round(f1_score(y_test, y_pred, average="weighted", zero_division=0) * 100, 2),
        "roc_auc": roc_auc,
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
    }


def train_all(data_path: str):
    df = pd.read_csv(data_path)
    X = df[FEATURE_ORDER].values
    y = df["label"].values
    classes_list = sorted(set(y))

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    MODEL_ROOT.mkdir(parents=True, exist_ok=True)

    rf_model = RandomForestClassifier(n_estimators=150, max_depth=12, random_state=42)
    t0 = time.time()
    rf_model.fit(X_train, y_train)
    train_time = round(time.time() - t0, 3)

    t0 = time.time()
    metrics = evaluate(rf_model, X_test, y_test, classes_list)
    infer_time = round((time.time() - t0) / max(len(X_test), 1), 6)

    metrics["training_time_s"] = train_time
    metrics["inference_time_s"] = infer_time
    metrics["description"] = "Random Forest Classifier (150 Bagged Decision Trees)"

    joblib.dump(rf_model, MODEL_ROOT / "random_forest.joblib")
    try:
        from app.ml.model_registry import invalidate_model_cache
        invalidate_model_cache()
    except Exception:
        pass

    # Clean up other joblib binaries
    for legacy in ["gradient_boosting.joblib", "decision_tree.joblib", "logistic_regression.joblib", "catboost.joblib", "lightgbm.joblib", "xgboost.joblib"]:
        f_legacy = MODEL_ROOT / legacy
        if f_legacy.exists():
            try:
                f_legacy.unlink()
            except Exception:
                pass

    best_model = "random_forest"
    (MODEL_ROOT / "best_model.txt").write_text(best_model)

    results = {
        "random_forest": metrics,
    }

    with open(MODEL_ROOT / "benchmark_results.json", "w") as f:
        json.dump({
            "results": results,
            "best_model": "random_forest",
            "feature_order": FEATURE_ORDER,
            "last_trained_at": datetime.now(timezone.utc).isoformat()
        }, f, indent=2)

    print(f"Training complete. Authoritative model: Random Forest (Accuracy: {metrics['accuracy']}%, F1: {metrics['f1_score']}%)")
    return results, best_model


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default=str(Path(__file__).resolve().parents[3] / "datasets" / "combined" / "processed" / "training_data.csv"))
    args = parser.parse_args()
    train_all(args.data)
