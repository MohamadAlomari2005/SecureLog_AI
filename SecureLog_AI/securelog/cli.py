"""Command-line interface for SecureLog AI (generate, train, evaluate, analyze)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any
import numpy as np
import pandas as pd

from securelog.features import build_window_features, compute_account_baselines
from securelog.generator import write_dataset
from securelog.model import (
    compute_metrics,
    load_model_artifact,
    save_model_artifact,
    score_windows_with_model,
    split_windows_by_time,
    train_isolation_forest,
    tune_threshold_on_validation,
)
from securelog.parser import DEFAULT_MAX_FILE_BYTES, parse_events_file
from securelog.report import build_ranked_alerts_table, write_reports
from securelog.rules import evaluate_rule_baseline


def _attach_ground_truth_if_available(
    windows_df: pd.DataFrame,
    events: list[dict[str, Any]],
    truth_path: str | None,
) -> np.ndarray | None:
    """Map ground-truth window attack labels strictly for evaluation (never fed to features)."""
    if not truth_path or not os.path.exists(truth_path) or windows_df.empty:
        return None

    truth_df = pd.read_csv(truth_path)
    if "event_id" not in truth_df.columns or "is_attack" not in truth_df.columns:
        return None

    truth_map = dict(zip(truth_df["event_id"].astype(str), truth_df["is_attack"].astype(int)))
    bucket_attack: dict[tuple[str, str], int] = {}

    for ev in events:
        eid = str(ev["event_id"])
        is_atk = int(truth_map.get(eid, 0))
        ts = ev["timestamp_utc"]
        floored_min = (ts.minute // 10) * 10
        w_start = ts.replace(minute=floored_min, second=0, microsecond=0).strftime("%Y-%m-%d %H:%M:%S+00:00")
        key = (str(ev["account"]), w_start)
        if is_atk == 1:
            bucket_attack[key] = 1
        elif key not in bucket_attack:
            bucket_attack[key] = 0

    labels: list[int] = []
    for _, r in windows_df.iterrows():
        acct = str(r["account"])
        w_str = str(pd.to_datetime(r["window_start"], utc=True))
        labels.append(int(bucket_attack.get((acct, w_str), 0)))
    return np.asarray(labels, dtype=int)


def cmd_generate(args: argparse.Namespace) -> int:
    n_events, n_truth = write_dataset(
        events_path=args.events_out,
        truth_path=args.truth_out,
        days=args.days,
        num_accounts=args.accounts,
        seed=args.seed,
        start_date=args.start_date,
    )
    print(f"Generated {n_events} events -> {args.events_out} and {n_truth} labels -> {args.truth_out}")
    return 0


def cmd_train(args: argparse.Namespace) -> int:
    parsed = parse_events_file(args.input, max_bytes=args.max_mb * 1024 * 1024)
    windows_df = build_window_features(parsed.events)
    train_df, val_df, test_df = split_windows_by_time(windows_df)

    artifact = train_isolation_forest(
        train_df=train_df,
        random_state=args.seed,
        contamination=args.contamination,
    )

    labels = _attach_ground_truth_if_available(windows_df, parsed.events, args.truth)
    val_summary: dict[str, Any] = {}
    test_summary: dict[str, Any] = {}

    if labels is not None and not windows_df.empty:
        w_times = pd.to_datetime(windows_df["window_start"], utc=True)
        from securelog.model import DEFAULT_TRAIN_END, DEFAULT_VAL_END
        val_mask = (w_times >= DEFAULT_TRAIN_END) & (w_times < DEFAULT_VAL_END)
        test_mask = w_times >= DEFAULT_VAL_END

        val_th, val_summary = tune_threshold_on_validation(
            val_df=val_df,
            val_labels=labels[val_mask.to_numpy()],
            artifact=artifact,
        )
        artifact["threshold"] = val_th

        test_anom, _ = score_windows_with_model(test_df, artifact)
        test_pred = (test_anom >= val_th).astype(int)
        test_summary = compute_metrics(labels[test_mask.to_numpy()], test_pred)
    else:
        anom_train, _ = score_windows_with_model(train_df, artifact)
        artifact["threshold"] = float(np.quantile(anom_train, 0.95)) if len(anom_train) else 0.55

    save_model_artifact(artifact, args.model_out)
    print(f"Saved model artifact -> {args.model_out} (threshold={artifact['threshold']:.4f})")
    if val_summary:
        print("Validation tuning:", json.dumps(val_summary))
    if test_summary:
        print("Test set model metrics:", json.dumps(test_summary))
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    parsed = parse_events_file(args.input, max_bytes=args.max_mb * 1024 * 1024)
    windows_df = build_window_features(parsed.events)
    baselines = compute_account_baselines(windows_df)
    ruled_df = evaluate_rule_baseline(windows_df)

    model_threshold: float | None = None
    if args.model and os.path.exists(args.model):
        artifact = load_model_artifact(args.model)
        anom_scores, _ = score_windows_with_model(ruled_df, artifact)
        ruled_df["anomaly_score"] = anom_scores
        model_threshold = float(artifact.get("threshold", 0.55))
    elif not ruled_df.empty:
        # Fit on-the-fly if no pre-trained model file is supplied
        train_df, val_df, _ = split_windows_by_time(ruled_df)
        fit_source = train_df if len(train_df) >= 5 else ruled_df
        artifact = train_isolation_forest(fit_source, random_state=args.seed)
        anom_scores, _ = score_windows_with_model(ruled_df, artifact)
        ruled_df["anomaly_score"] = anom_scores
        labels = _attach_ground_truth_if_available(ruled_df, parsed.events, args.truth)
        if labels is not None and not val_df.empty:
            w_times = pd.to_datetime(ruled_df["window_start"], utc=True)
            from securelog.model import DEFAULT_TRAIN_END, DEFAULT_VAL_END
            val_mask = (w_times >= DEFAULT_TRAIN_END) & (w_times < DEFAULT_VAL_END)
            model_threshold, _ = tune_threshold_on_validation(val_df, labels[val_mask.to_numpy()], artifact)
        else:
            model_threshold = float(np.quantile(anom_scores, 0.95)) if len(anom_scores) else 0.55

    metrics_summary: dict[str, Any] = {
        "split_counts": {
            "total_windows": int(len(ruled_df)),
        }
    }
    labels = _attach_ground_truth_if_available(ruled_df, parsed.events, args.truth)
    if labels is not None and not ruled_df.empty:
        w_times = pd.to_datetime(ruled_df["window_start"], utc=True)
        from securelog.model import DEFAULT_TRAIN_END, DEFAULT_VAL_END
        train_mask = w_times < DEFAULT_TRAIN_END
        val_mask = (w_times >= DEFAULT_TRAIN_END) & (w_times < DEFAULT_VAL_END)
        test_mask = w_times >= DEFAULT_VAL_END

        metrics_summary["split_counts"] = {
            "train_windows_days_1_7": int(train_mask.sum()),
            "val_windows_days_8_10": int(val_mask.sum()),
            "test_windows_days_11_14": int(test_mask.sum()),
        }

        if test_mask.sum() > 0:
            y_test = labels[test_mask.to_numpy()]
            rule_test_pred = ruled_df.loc[test_mask, "rule_flagged"].astype(int).to_numpy()
            metrics_summary["rule_baseline_test"] = compute_metrics(y_test, rule_test_pred)

            if "anomaly_score" in ruled_df.columns and model_threshold is not None:
                model_test_pred = (
                    ruled_df.loc[test_mask, "anomaly_score"].to_numpy() >= model_threshold
                ).astype(int)
                metrics_summary["isolation_forest_test"] = compute_metrics(y_test, model_test_pred)

    alerts_df = build_ranked_alerts_table(
        df=ruled_df,
        baselines=baselines,
        model_threshold=model_threshold,
    )

    err_dicts = [
        {"line_number": e.line_number, "reason": e.reason, "raw_snippet": e.raw_snippet}
        for e in parsed.errors
    ]

    html_path, csv_path = write_reports(
        out_dir=args.out,
        windows_df=ruled_df,
        alerts_df=alerts_df,
        parse_errors=err_dicts,
        metrics_summary=metrics_summary,
    )

    print(f"Analysis complete: {len(ruled_df)} windows, {len(alerts_df)} alerts ('needs review').")
    print(f"HTML report: {html_path}")
    print(f"CSV alerts : {csv_path}")
    if "rule_baseline_test" in metrics_summary:
        print("Test Rule Metrics :", json.dumps(metrics_summary["rule_baseline_test"]))
    if "isolation_forest_test" in metrics_summary:
        print("Test Model Metrics:", json.dumps(metrics_summary["isolation_forest_test"]))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securelog",
        description="Detect suspicious sign-in activity in authentication logs and explain alerts.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="Generate synthetic authentication logs and ground truth.")
    p_gen.add_argument("--events-out", default="data/events.csv", help="Output path for events CSV.")
    p_gen.add_argument("--truth-out", default="data/ground_truth.csv", help="Output path for ground truth CSV.")
    p_gen.add_argument("--days", type=int, default=14, help="Number of days to simulate.")
    p_gen.add_argument("--accounts", type=int, default=50, help="Number of user accounts.")
    p_gen.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility.")
    p_gen.add_argument("--start-date", default="2026-11-18T00:00:00Z", help="Simulation start timestamp (UTC).")
    p_gen.set_defaults(func=cmd_generate)

    p_train = sub.add_parser("train", help="Train Isolation Forest on training split and save artifact.")
    p_train.add_argument("--input", required=True, help="Path to input events CSV.")
    p_train.add_argument("--truth", default=None, help="Optional ground-truth CSV for tuning/evaluation.")
    p_train.add_argument("--model-out", default="models/isolation_forest.joblib", help="Output joblib path.")
    p_train.add_argument("--seed", type=int, default=42, help="Random seed.")
    p_train.add_argument("--contamination", type=float, default=0.05, help="Expected anomaly contamination.")
    p_train.add_argument("--max-mb", type=int, default=50, help="Max allowed input file size in MB.")
    p_train.set_defaults(func=cmd_train)

    p_ana = sub.add_parser("analyze", help="Parse logs, detect anomalies, and write HTML & CSV reports.")
    p_ana.add_argument("--input", required=True, help="Path to input events CSV.")
    p_ana.add_argument("--out", default="report", help="Output directory for report.html and ranked_alerts.csv.")
    p_ana.add_argument("--truth", default=None, help="Optional ground-truth CSV for test-set evaluation.")
    p_ana.add_argument("--model", default="models/isolation_forest.joblib", help="Optional saved model artifact.")
    p_ana.add_argument("--seed", type=int, default=42, help="Random seed if fitting on-the-fly.")
    p_ana.add_argument("--max-mb", type=int, default=50, help="Max allowed input file size in MB.")
    p_ana.set_defaults(func=cmd_analyze)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
