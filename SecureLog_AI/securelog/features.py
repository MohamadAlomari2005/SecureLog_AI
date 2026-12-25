"""Time-window feature engineering per account (10-minute windows) and baseline baselines."""

from __future__ import annotations

import collections
import datetime as dt
from typing import Any
import numpy as np
import pandas as pd


FEATURE_COLUMNS = [
    "failure_count",
    "success_count",
    "distinct_sources",
    "distinct_countries",
    "off_hours_count",
    "failure_ratio",
    "country_switch_flag",
]


def _floor_to_10min(ts: dt.datetime) -> dt.datetime:
    ts_utc = ts.astimezone(dt.timezone.utc)
    floored_minute = (ts_utc.minute // 10) * 10
    return ts_utc.replace(minute=floored_minute, second=0, microsecond=0)


def _is_off_hours(ts: dt.datetime, usual_start: int = 7, usual_end: int = 19) -> bool:
    hour = ts.astimezone(dt.timezone.utc).hour
    return not (usual_start <= hour < usual_end)


def build_window_features(
    events: list[dict[str, Any]],
    window_minutes: int = 10,
) -> pd.DataFrame:
    """Sort events by timestamp and aggregate per-account features over fixed time windows.

    Complexity note:
      Sorting N events costs O(N log N) and grouping/scanning in chronological order
      costs O(N), yielding O(N log N) overall vs O(N^2) for a naive pairwise scan.
    """
    if not events:
        return pd.DataFrame(
            columns=[
                "account",
                "window_start",
                "window_end",
                "event_count",
                *FEATURE_COLUMNS,
                "sample_ips",
                "sample_countries",
                "had_success_after_failures",
                "source_spray_failures",
            ]
        )

    # Sort deterministically by timestamp_utc then event_id: O(N log N)
    sorted_events = sorted(
        events,
        key=lambda e: (e["timestamp_utc"], str(e.get("event_id", ""))),
    )

    # Track per-source IP failure timestamps in a sliding deque for spray awareness
    source_fail_times: dict[str, collections.deque[dt.datetime]] = collections.defaultdict(
        collections.deque
    )
    window_delta = dt.timedelta(minutes=window_minutes)

    # First pass to compute source-level failure burst counts per event
    event_source_spray_counts: list[int] = []
    for ev in sorted_events:
        ts: dt.datetime = ev["timestamp_utc"]
        src_ip: str = ev["source_ip"]
        outcome: str = ev["outcome"]
        dq = source_fail_times[src_ip]
        while dq and (ts - dq[0]) > window_delta:
            dq.popleft()
        if outcome == "failure":
            dq.append(ts)
            event_source_spray_counts.append(len(dq))
        else:
            event_source_spray_counts.append(len(dq))

    # Group events per account into fixed 10-minute windows
    buckets: dict[tuple[str, dt.datetime], list[tuple[dict[str, Any], int]]] = collections.defaultdict(list)
    account_prior_countries: dict[str, set[str]] = collections.defaultdict(set)

    for ev, spray_cnt in zip(sorted_events, event_source_spray_counts):
        acct = ev["account"]
        ts = ev["timestamp_utc"]
        if window_minutes == 10:
            w_start = _floor_to_10min(ts)
        else:
            epoch_sec = int(ts.timestamp())
            w_sec = (epoch_sec // (window_minutes * 60)) * (window_minutes * 60)
            w_start = dt.datetime.fromtimestamp(w_sec, tz=dt.timezone.utc)
        buckets[(acct, w_start)].append((ev, spray_cnt))

    # Sort bucket keys chronologically so prior-country state progresses strictly forward in time
    sorted_keys = sorted(buckets.keys(), key=lambda k: (k[1], k[0]))

    rows: list[dict[str, Any]] = []
    for acct, w_start in sorted_keys:
        items = buckets[(acct, w_start)]
        w_end = w_start + window_delta

        failures = 0
        successes = 0
        off_hours = 0
        ips: set[str] = set()
        countries: set[str] = set()
        max_spray = 0

        # Track whether a success occurs within the window after >= 5 failures
        consecutive_failures = 0
        had_success_after_5_failures = False

        for ev, spray_cnt in items:
            outcome = ev["outcome"]
            ts = ev["timestamp_utc"]
            ips.add(ev["source_ip"])
            countries.add(ev["country"])
            if spray_cnt > max_spray:
                max_spray = spray_cnt
            if _is_off_hours(ts):
                off_hours += 1

            if outcome == "failure":
                failures += 1
                consecutive_failures += 1
            elif outcome == "success":
                successes += 1
                if consecutive_failures >= 5:
                    had_success_after_5_failures = True
                consecutive_failures = 0

        total_cnt = failures + successes
        fail_ratio = float(failures / total_cnt) if total_cnt > 0 else 0.0

        seen_before = account_prior_countries[acct]
        has_new_country = 1 if (len(seen_before) > 0 and not countries.issubset(seen_before)) else 0
        account_prior_countries[acct].update(countries)

        rows.append(
            {
                "account": acct,
                "window_start": w_start,
                "window_end": w_end,
                "event_count": total_cnt,
                "failure_count": failures,
                "success_count": successes,
                "distinct_sources": len(ips),
                "distinct_countries": len(countries),
                "off_hours_count": off_hours,
                "failure_ratio": round(fail_ratio, 4),
                "country_switch_flag": has_new_country,
                "sample_ips": ",".join(sorted(ips)),
                "sample_countries": ",".join(sorted(countries)),
                "had_success_after_failures": had_success_after_5_failures,
                "source_spray_failures": max_spray,
            }
        )

    df = pd.DataFrame(rows)
    return df


def compute_account_baselines(df: pd.DataFrame) -> dict[str, dict[str, float]]:
    """Compute typical (median) feature values per account for transparent alert explanations."""
    if df.empty:
        return {}
    baselines: dict[str, dict[str, float]] = {}
    for acct, grp in df.groupby("account"):
        baselines[str(acct)] = {
            "median_failures": float(grp["failure_count"].median()),
            "median_successes": float(grp["success_count"].median()),
            "median_sources": float(grp["distinct_sources"].median()),
            "median_countries": float(grp["distinct_countries"].median()),
            "median_off_hours": float(grp["off_hours_count"].median()),
            "usual_countries": ",".join(
                sorted({c for s in grp["sample_countries"] if s for c in str(s).split(",")})
            ),
        }
    return baselines
