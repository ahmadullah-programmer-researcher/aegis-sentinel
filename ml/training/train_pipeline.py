"""Reproducible ML Training & Versioning Pipeline (Isolation Forest + Random Forest + KMeans Clustering)."""

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any

import joblib
import numpy as np
import pandas as pd
from sklearn.cluster import MiniBatchKMeans
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.preprocessing import RobustScaler

from ml.features.feature_schema import CANONICAL_FEATURE_COLUMNS
from ml.preprocessing.dataset_loader import generate_benchmark_synthetic_flows, load_cicids2017_csv


def train_and_evaluate(
    dataset_path: str | None = None,
    output_dir: str = "ml/models/artifacts",
    version_tag: str = "v1.0.0",
) -> Dict[str, Any]:
    """Trains supervised, unsupervised, and clustering models with strict train/test isolation."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    if dataset_path and Path(dataset_path).exists():
        X, y = load_cicids2017_csv(Path(dataset_path))
        dataset_source = str(dataset_path)
    else:
        X, y = generate_benchmark_synthetic_flows(n_samples=3000, random_state=42)
        dataset_source = "synthetic_verification_baseline"

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=42
    )

    # Fit scaler strictly on training split to prevent data leakage
    scaler = RobustScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # 1. Supervised Random Forest (class_weight='balanced' handles network dataset imbalance)
    rf = RandomForestClassifier(
        n_estimators=150,
        max_depth=14,
        min_samples_leaf=3,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    )
    rf.fit(X_train_scaled, y_train)

    # 2. Unsupervised Isolation Forest (fit only on benign training traffic)
    benign_train = X_train_scaled[y_train == 0]
    iso = IsolationForest(
        n_estimators=150,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(benign_train)

    # 3. Behavioral Clustering (KMeans centroids for traffic profile drift)
    kmeans = MiniBatchKMeans(n_clusters=6, random_state=42, batch_size=256, n_init="auto")
    kmeans.fit(benign_train)

    # Evaluate on held-out test set
    t0 = time.perf_counter()
    y_prob = rf.predict_proba(X_test_scaled)[:, 1]
    y_pred = (y_prob >= 0.5).astype(int)
    latency_ms = ((time.perf_counter() - t0) / max(len(X_test), 1)) * 1000.0

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / max(fp + tn, 1))
    fnr = float(fn / max(fn + tp, 1))

    # Feature importance for explainability
    importances = dict(zip(CANONICAL_FEATURE_COLUMNS, [round(float(v), 5) for v in rf.feature_importances_]))

    metrics: Dict[str, Any] = {
        "model_version": version_tag,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_source": dataset_source,
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "avg_inference_latency_ms": round(latency_ms, 5),
        "throughput_flows_per_sec": round(1000.0 / max(latency_ms, 1e-6), 1),
        "top_features": dict(sorted(importances.items(), key=lambda x: x[1], reverse=True)[:8]),
    }

    artifact_bundle = {
        "version": version_tag,
        "feature_columns": CANONICAL_FEATURE_COLUMNS,
        "scaler": scaler,
        "random_forest": rf,
        "isolation_forest": iso,
        "kmeans": kmeans,
        "metrics": metrics,
    }

    model_file = out_path / f"aegis_ensemble_{version_tag}.joblib"
    latest_file = out_path / "aegis_ensemble_latest.joblib"
    metrics_file = out_path / "metrics_latest.json"

    joblib.dump(artifact_bundle, model_file)
    joblib.dump(artifact_bundle, latest_file)
    metrics_file.write_text(json.dumps(metrics, indent=2))

    return metrics


if __name__ == "__main__":
    report = train_and_evaluate()
    print(json.dumps(report, indent=2))
