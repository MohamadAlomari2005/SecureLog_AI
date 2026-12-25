"""Safe HTML and ranked CSV report builder with Jinja2 autoescaping and Matplotlib charts."""

from __future__ import annotations

import csv
import os
from typing import Any
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from jinja2 import Environment, FileSystemLoader, select_autoescape


def build_ranked_alerts_table(
    df: pd.DataFrame,
    baselines: dict[str, dict[str, float]],
    model_threshold: float | None = None,
) -> pd.DataFrame:
    """Merge rule and model flags into a unified ranked alerts table labeled 'needs review'."""
    if df.empty:
        return pd.DataFrame(
            columns=[
                "rank",
                "status",
                "account",
                "window_start",
                "combined_score",
                "rule_flagged",
                "model_flagged",
                "anomaly_score",
                "failure_count",
                "success_count",
                "distinct_sources",
                "distinct_countries",
                "off_hours_count",
                "evidence",
            ]
        )

    from securelog.model import explain_window_anomaly

    work = df.copy()
    has_rule = "rule_flagged" in work.columns
    has_anom = "anomaly_score" in work.columns

    if not has_rule:
        work["rule_flagged"] = False
        work["rule_score"] = 0.0
        work["rule_reasons"] = ""

    if not has_anom:
        work["anomaly_score"] = 0.0

    th = model_threshold if model_threshold is not None else 0.55
    work["model_flagged"] = work["anomaly_score"].astype(float) >= float(th)

    alerts_rows: list[dict[str, Any]] = []
    for _, r in work.iterrows():
        r_flag = bool(r["rule_flagged"])
        m_flag = bool(r["model_flagged"])
        if not (r_flag or m_flag):
            continue

        r_score = float(r.get("rule_score", 0.0))
        a_score = float(r.get("anomaly_score", 0.0))
        # Normalize anomaly score into [0, 1] range for combined ranking
        norm_anom = max(0.0, min(1.0, (a_score - 0.35) / 0.50))
        combined = round(0.5 * r_score + 0.5 * norm_anom, 4)

        acct = str(r["account"])
        explanation = explain_window_anomaly(r, baselines.get(acct))
        rule_detail = str(r.get("rule_reasons", ""))
        evidence_parts: list[str] = []
        if r_flag and rule_detail:
            evidence_parts.append(f"Rule: {rule_detail}")
        if m_flag:
            evidence_parts.append(f"IsolationForest score={a_score:.4f} (>= {th:.4f})")
        evidence_parts.append(f"Context: {explanation}")

        alerts_rows.append(
            {
                "status": "needs review",
                "account": acct,
                "window_start": str(r["window_start"]),
                "combined_score": combined,
                "rule_flagged": r_flag,
                "model_flagged": m_flag,
                "anomaly_score": round(a_score, 4),
                "failure_count": int(r["failure_count"]),
                "success_count": int(r["success_count"]),
                "distinct_sources": int(r["distinct_sources"]),
                "distinct_countries": int(r["distinct_countries"]),
                "off_hours_count": int(r["off_hours_count"]),
                "evidence": " | ".join(evidence_parts),
            }
        )

    alerts_df = pd.DataFrame(alerts_rows)
    if alerts_df.empty:
        alerts_df = pd.DataFrame(
            columns=[
                "rank",
                "status",
                "account",
                "window_start",
                "combined_score",
                "rule_flagged",
                "model_flagged",
                "anomaly_score",
                "failure_count",
                "success_count",
                "distinct_sources",
                "distinct_countries",
                "off_hours_count",
                "evidence",
            ]
        )
        return alerts_df

    alerts_df = alerts_df.sort_values(
        by=["combined_score", "failure_count", "window_start"],
        ascending=[False, False, True],
    ).reset_index(drop=True)
    alerts_df.insert(0, "rank", range(1, len(alerts_df) + 1))
    return alerts_df


def _generate_charts(df: pd.DataFrame, out_dir: str) -> dict[str, str]:
    """Generate clean summary charts in out_dir and return filenames."""
    charts: dict[str, str] = {}
    if df.empty:
        return charts

    # Chart 1: Failures over time by 10-minute window
    fig, ax = plt.subplots(figsize=(8, 3.2))
    ts_series = pd.to_datetime(df["window_start"], utc=True)
    by_win = df.assign(_w=ts_series).groupby("_w")["failure_count"].sum().sort_index()
    ax.plot(by_win.index, by_win.values, color="#1f4e78", linewidth=1.6)
    ax.set_title("Authentication Failures Across Time Windows")
    ax.set_xlabel("Window Start (UTC)")
    ax.set_ylabel("Total Failures")
    ax.grid(True, linestyle="--", alpha=0.4)
    fig.tight_layout()
    fail_chart = "failures_timeline.png"
    fig.savefig(os.path.join(out_dir, fail_chart), dpi=120)
    plt.close(fig)
    charts["failures_timeline"] = fail_chart

    # Chart 2: Top 10 accounts by failure count
    fig2, ax2 = plt.subplots(figsize=(8, 3.2))
    top_accts = (
        df.groupby("account")["failure_count"]
        .sum()
        .sort_values(ascending=False)
        .head(10)
        .iloc[::-1]
    )
    ax2.barh(top_accts.index.astype(str), top_accts.values, color="#b85d19")
    ax2.set_title("Top 10 Accounts by Failed Sign-Ins")
    ax2.set_xlabel("Failed Sign-Ins")
    ax2.grid(True, axis="x", linestyle="--", alpha=0.4)
    fig2.tight_layout()
    acct_chart = "top_accounts_failures.png"
    fig2.savefig(os.path.join(out_dir, acct_chart), dpi=120)
    plt.close(fig2)
    charts["top_accounts"] = acct_chart

    return charts


def write_reports(
    out_dir: str,
    windows_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    parse_errors: list[dict[str, Any]],
    metrics_summary: dict[str, Any],
    templates_dir: str = "templates",
) -> tuple[str, str]:
    """Write ranked_alerts.csv and auto-escaped report.html to out_dir."""
    os.makedirs(out_dir, exist_ok=True)

    csv_path = os.path.join(out_dir, "ranked_alerts.csv")
    csv_cols = [
        "rank",
        "status",
        "account",
        "window_start",
        "combined_score",
        "rule_flagged",
        "model_flagged",
        "anomaly_score",
        "failure_count",
        "success_count",
        "distinct_sources",
        "distinct_countries",
        "off_hours_count",
        "evidence",
    ]
    alerts_df.reindex(columns=csv_cols).to_csv(csv_path, index=False, encoding="utf-8")

    charts = _generate_charts(windows_df, out_dir)

    env = Environment(
        loader=FileSystemLoader(templates_dir),
        autoescape=select_autoescape(["html", "htm", "xml"]),
    )
    template = env.get_template("report.html")

    html_content = template.render(
        total_windows=len(windows_df),
        total_alerts=len(alerts_df),
        parse_error_count=len(parse_errors),
        parse_errors=parse_errors[:50],
        alerts=alerts_df.to_dict(orient="records")[:100],
        metrics=metrics_summary,
        charts=charts,
    )

    html_path = os.path.join(out_dir, "report.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return html_path, csv_path
