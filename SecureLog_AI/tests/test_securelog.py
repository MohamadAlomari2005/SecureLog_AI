"""Comprehensive test suite for SecureLog AI."""

from __future__ import annotations

import csv
import datetime as dt
import os
from pathlib import Path
import pytest

from securelog.cli import main as cli_main
from securelog.features import build_window_features, compute_account_baselines
from securelog.generator import generate_dataset, write_dataset
from securelog.model import score_windows_with_model, split_windows_by_time, train_isolation_forest
from securelog.parser import parse_events_file
from securelog.report import build_ranked_alerts_table, write_reports
from securelog.rules import evaluate_rule_baseline


def test_hand_checked_20_events_and_window_boundaries() -> None:
    """Verify exact feature calculations on a hand-checked 20-event dataset and 10-min boundaries."""
    base = dt.datetime(2026, 11, 20, 8, 0, 0, tzinfo=dt.timezone.utc)
    events = []

    # 12 failure events in [08:00, 08:10) for alice (10-min window start = 08:00)
    for i in range(12):
        events.append(
            {
                "event_id": f"E{i+1:02d}",
                "timestamp_utc": base + dt.timedelta(seconds=i * 30),
                "account": "alice@example.test",
                "source_ip": "192.0.2.10",
                "country": "JO",
                "outcome": "failure",
            }
        )

    # 3 success events in [08:10, 08:20) for alice (10-min window start = 08:10)
    for j in range(3):
        events.append(
            {
                "event_id": f"E{13+j:02d}",
                "timestamp_utc": base + dt.timedelta(minutes=11, seconds=j * 20),
                "account": "alice@example.test",
                "source_ip": "192.0.2.10",
                "country": "JO",
                "outcome": "success",
            }
        )

    # 5 events (2 failures + 3 successes) for bob in [09:00, 09:10)
    for k in range(5):
        events.append(
            {
                "event_id": f"E{16+k:02d}",
                "timestamp_utc": base + dt.timedelta(hours=1, seconds=k * 10),
                "account": "bob@example.test",
                "source_ip": "198.51.100.20",
                "country": "US",
                "outcome": "failure" if k < 2 else "success",
            }
        )

    assert len(events) == 20
    df = build_window_features(events, window_minutes=10)
    assert len(df) == 3

    alice_w1 = df[(df["account"] == "alice@example.test") & (df["window_start"] == base)].iloc[0]
    assert int(alice_w1["failure_count"]) == 12
    assert int(alice_w1["success_count"]) == 0
    assert int(alice_w1["distinct_sources"]) == 1
    assert int(alice_w1["distinct_countries"]) == 1

    alice_w2 = df[
        (df["account"] == "alice@example.test")
        & (df["window_start"] == base + dt.timedelta(minutes=10))
    ].iloc[0]
    assert int(alice_w2["failure_count"]) == 0
    assert int(alice_w2["success_count"]) == 3

    bob_w1 = df[
        (df["account"] == "bob@example.test")
        & (df["window_start"] == base + dt.timedelta(hours=1))
    ].iloc[0]
    assert int(bob_w1["failure_count"]) == 2
    assert int(bob_w1["success_count"]) == 3


def test_parser_handles_malformed_empty_duplicates_and_does_not_mutate(tmp_path: Path) -> None:
    """Parser must report bad rows with line numbers, skip duplicates, handle empty files, and keep input untouched."""
    empty_file = tmp_path / "empty.csv"
    empty_file.write_text("", encoding="utf-8")
    empty_res = parse_events_file(str(empty_file))
    assert empty_res.events == []
    assert empty_res.errors == []

    log_file = tmp_path / "events.csv"
    original_content = (
        "event_id,timestamp_utc,account,source_ip,country,outcome\n"
        "EV-1,2026-11-18T10:00:00Z,u1@example.test,192.0.2.1,JO,success\n"
        "EV-2,not-a-timestamp,u2@example.test,192.0.2.2,JO,failure\n"
        "EV-1,2026-11-18T10:05:00Z,u1@example.test,192.0.2.1,JO,success\n"
        "EV-3,2026-11-18T10:06:00Z,u3@example.test,invalid_ip,JO,failure\n"
        "EV-4,2026-11-18T10:07:00Z,u4@example.test,192.0.2.4,JO,unknown_outcome\n"
    )
    log_file.write_text(original_content, encoding="utf-8")

    res = parse_events_file(str(log_file))
    assert len(res.events) == 1
    assert res.events[0]["event_id"] == "EV-1"
    assert len(res.errors) == 4
    assert [e.line_number for e in res.errors] == [3, 4, 5, 6]
    assert log_file.read_text(encoding="utf-8") == original_content


def test_script_tag_is_escaped_in_html_report(tmp_path: Path) -> None:
    """An account name containing <script> must appear escaped as text in report.html."""
    xss_acct = "<script>alert(1)</script>@example.test"
    base = dt.datetime(2026, 11, 20, 12, 0, 0, tzinfo=dt.timezone.utc)
    events = [
        {
            "event_id": f"XSS-{i}",
            "timestamp_utc": base + dt.timedelta(seconds=i * 10),
            "account": xss_acct,
            "source_ip": "192.0.2.99",
            "country": "JO",
            "outcome": "failure",
        }
        for i in range(12)
    ]

    w_df = build_window_features(events)
    baselines = compute_account_baselines(w_df)
    ruled = evaluate_rule_baseline(w_df)
    alerts = build_ranked_alerts_table(ruled, baselines, model_threshold=0.5)
    html_path, _ = write_reports(str(tmp_path), ruled, alerts, [], {})

    html_text = Path(html_path).read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text


def test_model_smoke_and_time_split_end_to_end_cli(tmp_path: Path) -> None:
    """Smoke test for Isolation Forest training/scoring and full CLI `analyze` run."""
    events_csv = tmp_path / "events.csv"
    truth_csv = tmp_path / "ground_truth.csv"
    out_dir = tmp_path / "report"

    n_ev, n_tr = write_dataset(
        events_path=str(events_csv),
        truth_path=str(truth_csv),
        days=14,
        num_accounts=15,
        seed=42,
    )
    assert n_ev == n_tr and n_ev > 100

    parsed = parse_events_file(str(events_csv))
    w_df = build_window_features(parsed.events)
    train_df, val_df, test_df = split_windows_by_time(w_df)
    assert len(train_df) > 0 and len(val_df) > 0 and len(test_df) > 0

    artifact = train_isolation_forest(train_df, random_state=42)
    anom_scores, _ = score_windows_with_model(test_df, artifact)
    assert len(anom_scores) == len(test_df)
    assert float(anom_scores.max()) > float(anom_scores.min())

    rc = cli_main(
        [
            "analyze",
            "--input",
            str(events_csv),
            "--truth",
            str(truth_csv),
            "--out",
            str(out_dir),
        ]
    )
    assert rc == 0
    assert (out_dir / "report.html").exists()
    assert (out_dir / "ranked_alerts.csv").exists()
    alerts_text = (out_dir / "ranked_alerts.csv").read_text(encoding="utf-8")
    assert "needs review" in alerts_text
