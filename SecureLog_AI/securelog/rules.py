"""Transparent baseline rule engine for detecting suspicious sign-in windows."""

from __future__ import annotations

from typing import Any
import pandas as pd


def evaluate_rule_baseline(
    df: pd.DataFrame,
    failure_threshold: int = 10,
    prior_failures_for_success: int = 5,
    spray_source_threshold: int = 15,
) -> pd.DataFrame:
    """Apply transparent rule logic and produce human-readable evidence per window."""
    if df.empty:
        out = df.copy()
        out["rule_flagged"] = pd.Series(dtype=bool)
        out["rule_score"] = pd.Series(dtype=float)
        out["rule_reasons"] = pd.Series(dtype=str)
        return out

    out = df.copy()
    flagged_list: list[bool] = []
    score_list: list[float] = []
    reasons_list: list[str] = []

    for _, row in out.iterrows():
        reasons: list[str] = []
        score = 0.0

        failures = int(row["failure_count"])
        successes = int(row["success_count"])
        distinct_countries = int(row["distinct_countries"])
        country_switch = int(row["country_switch_flag"])
        had_success_after_5 = bool(row.get("had_success_after_failures", False))
        spray_fails = int(row.get("source_spray_failures", 0))

        if failures >= failure_threshold:
            reasons.append(f"{failures} failures in 10m window (>= {failure_threshold})")
            score += min(1.0, failures / float(failure_threshold * 2))

        if had_success_after_5 and successes > 0:
            reasons.append(
                f"successful sign-in after >= {prior_failures_for_success} consecutive failures"
            )
            score += 0.85

        if distinct_countries >= 2 and country_switch == 1 and successes > 0:
            reasons.append(
                f"multiple/new countries ({row.get('sample_countries', '')}) with successful sign-in"
            )
            score += 0.75

        if spray_fails >= spray_source_threshold and failures >= 1:
            reasons.append(
                f"source IP triggered {spray_fails} failures across accounts (>= {spray_source_threshold})"
            )
            score += 0.65

        is_flagged = len(reasons) > 0
        flagged_list.append(is_flagged)
        score_list.append(round(min(1.0, score), 4))
        reasons_list.append(" | ".join(reasons) if reasons else "within normal rule thresholds")

    out["rule_flagged"] = flagged_list
    out["rule_score"] = score_list
    out["rule_reasons"] = reasons_list
    return out


def summarize_rule_alerts(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Build ranked alert dictionaries for rule-flagged windows."""
    if df.empty or "rule_flagged" not in df.columns:
        return []
    flagged = df[df["rule_flagged"]].sort_values(
        by=["rule_score", "failure_count", "window_start"],
        ascending=[False, False, True],
    )
    alerts: list[dict[str, Any]] = []
    for _, r in flagged.iterrows():
        alerts.append(
            {
                "status": "needs review",
                "detector": "rule_baseline",
                "account": r["account"],
                "window_start": str(r["window_start"]),
                "score": float(r["rule_score"]),
                "failure_count": int(r["failure_count"]),
                "success_count": int(r["success_count"]),
                "distinct_sources": int(r["distinct_sources"]),
                "distinct_countries": int(r["distinct_countries"]),
                "off_hours_count": int(r["off_hours_count"]),
                "evidence": r["rule_reasons"],
            }
        )
    return alerts
