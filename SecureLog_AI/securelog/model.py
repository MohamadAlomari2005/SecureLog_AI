"""Unsupervised Isolation Forest detector with time-based split, validation tuning, and explanations."""

from __future__ import annotations

import datetime as dt
import math
import os
from typing import Any
import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from securelog.features import FEATURE_COLUMNS


DEFAULT_TRAIN_END = dt.datetime(2026, 11, 25, 0, 0, 0, tzinfo=dt.timezone.utc)  # Days 1-7
DEFAULT_VAL_END = dt.datetime(2026, 11, 28, 0, 0, 0, tzinfo=dt.timezone.utc)    # Days 8-10 (Days 11-14 = test)


def split_windows_by_time(
    df: pd.DataFrame,
    train_end: dt.datetime = DEFAULT_TRAIN_END,
    val_end: dt.datetime = DEFAULT_VAL_END,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split window features strictly by time (never randomly)."""
    if df.empty:
        return df.copy(), df.copy(), df.copy()

    w_times = pd.to_datetime(df["window_start"], utc=True)
    train_df = df[w_times < train_end].copy()
    val_df = df[(w_times >= train_end) & (w_times < val_end)].copy()
    test_df = df[w_times >= val_end].copy()
    return train_df, val_df, test_df


def _extract_feature_matrix(df: pd.DataFrame, feature_cols: list[str] | None = None) -> np.ndarray:
    cols = feature_cols or FEATURE_COLUMNS
    if df.empty:
        return np.empty((0, len(cols)), dtype=float)
    return df[cols].astype(float).to_numpy()


def train_isolation_forest(
    train_df: pd.DataFrame,
    random_state: int = 42,
    contamination: float = 0.05,
    n_estimators: int = 200,
) -> dict[str, Any]:
    """Fit IsolationForest on training windows and bundle metadata."""
    X_train = _extract_feature_matrix(train_df, FEATURE_COLUMNS)
    model = IsolationForest(
        n_estimators=n_estimators,
        contamination=contamination,
        random_state=random_state,
        n_jobs=-1,
    )
    model.fit(X_train)
    return {
        "model": model,
        "feature_columns": list(FEATURE_COLUMNS),
        "random_state": random_state,
        "contamination": contamination,
        "sklearn_version": sklearn.__version__,
        "trained_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "train_window_count": int(len(train_df)),
    }


def save_model_artifact(artifact: dict[str, Any], path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    joblib.dump(artifact, path)


def load_model_artifact(path: str) -> dict[str, Any]:
    return joblib.load(path)


def score_windows_with_model(
    df: pd.DataFrame,
    artifact: dict[str, Any],
) -> tuple[np.ndarray, np.ndarray]:
    """Return (anomaly_scores, normality_scores) where higher anomaly_score means more abnormal.

    Note: In scikit-learn IsolationForest, score_samples(X) returns higher values for normal
    observations and lower (more negative) values for anomalies. We invert score_samples so
    higher anomaly_score consistently represents higher anomaly severity.
    """
    if df.empty:
        return np.empty(0, dtype=float), np.empty(0, dtype=float)
    model: IsolationForest = artifact["model"]
    cols: list[str] = artifact.get("feature_columns", FEATURE_COLUMNS)
    X = _extract_feature_matrix(df, cols)
    raw_normality = model.score_samples(X)
    anomaly_score = -raw_normality
    return anomaly_score, raw_normality


def tune_threshold_on_validation(
    val_df: pd.DataFrame,
    val_labels: np.ndarray,
    artifact: dict[str, Any],
) -> tuple[float, dict[str, Any]]:
    """Choose anomaly score threshold on the validation set to maximize F1 (with tie-break on recall)."""
    if val_df.empty or len(val_labels) == 0:
        return 0.55, {"val_f1": 0.0, "val_precision": 0.0, "val_recall": 0.0}

    anom_scores, _ = score_windows_with_model(val_df, artifact)
    y_true = np.asarray(val_labels, dtype=int)

    candidates = np.unique(
        np.concatenate(
            [
                np.quantile(anom_scores, np.linspace(0.70, 0.995, 60)),
                np.linspace(float(np.min(anom_scores)), float(np.max(anom_scores)), 40),
            ]
        )
    )

    best_thresh = float(np.median(anom_scores))
    best_f1 = -1.0
    best_recall = -1.0
    best_prec = 0.0

    for th in candidates:
        y_pred = (anom_scores >= th).astype(int)
        f1 = float(f1_score(y_true, y_pred, zero_division=0))
        rec = float(recall_score(y_true, y_pred, zero_division=0))
        prec = float(precision_score(y_true, y_pred, zero_division=0))
        if (f1 > best_f1) or (math.isclose(f1, best_f1) and rec > best_recall):
            best_f1 = f1
            best_recall = rec
            best_prec = prec
            best_thresh = float(th)

    return best_thresh, {
        "val_threshold": round(best_thresh, 5),
        "val_f1": round(best_f1, 4),
        "val_precision": round(best_prec, 4),
        "val_recall": round(best_recall, 4),
    }


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
    """Compute precision, recall, F1, and confusion matrix counts."""
    y_t = np.asarray(y_true, dtype=int)
    y_p = np.asarray(y_pred, dtype=int)
    cm = confusion_matrix(y_t, y_p, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    return {
        "precision": round(float(precision_score(y_t, y_p, zero_division=0)), 4),
        "recall": round(float(recall_score(y_t, y_p, zero_division=0)), 4),
        "f1": round(float(f1_score(y_t, y_p, zero_division=0)), 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "confusion_matrix": [[tn, fp], [fn, tp]],
    }


def explain_window_anomaly(
    row: pd.Series,
    baseline: dict[str, float] | None,
) -> str:
    """Explain a window's features relative to the account's usual baseline."""
    b = baseline or {}
    med_fail = b.get("median_failures", 0.0)
    med_src = b.get("median_sources", 1.0)
    med_cty = b.get("median_countries", 1.0)
    med_off = b.get("median_off_hours", 0.0)

    parts = [
        f"{int(row['failure_count'])} failures (usual median {med_fail:g})",
        f"{int(row['success_count'])} successes",
        f"{int(row['distinct_sources'])} sources (usual median {med_src:g})",
        f"{int(row['distinct_countries'])} countries (usual median {med_cty:g})",
        f"{int(row['off_hours_count'])} off-hours events (usual median {med_off:g})",
    ]
    return "; ".join(parts)
