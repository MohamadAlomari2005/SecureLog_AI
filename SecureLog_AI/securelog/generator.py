"""Reproducible synthetic authentication log generator with ground-truth labels."""

from __future__ import annotations

import csv
import datetime as dt
import math
import os
import random
from typing import Any


DOC_SUBNETS = [
    "192.0.2.",      # TEST-NET-1 (RFC 5737)
    "198.51.100.",   # TEST-NET-2 (RFC 5737)
    "203.0.113.",    # TEST-NET-3 (RFC 5737)
]

COUNTRIES = [
    "JO", "US", "DE", "GB", "AE", "SA", "NL", "FR", "CA", "SG", "JP", "BR"
]


def _make_ip(subnet_prefix: str, host_octet: int) -> str:
    clamped = max(1, min(254, int(host_octet)))
    return f"{subnet_prefix}{clamped}"


def generate_dataset(
    days: int = 14,
    num_accounts: int = 50,
    seed: int = 42,
    start_date: str = "2026-11-18T00:00:00Z",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Generate normal sign-ins and injected attack scenarios with separate ground truth."""
    rng = random.Random(seed)
    start_dt = dt.datetime.fromisoformat(start_date.replace("Z", "+00:00"))
    if start_dt.tzinfo is None:
        start_dt = start_dt.replace(tzinfo=dt.timezone.utc)

    accounts: list[dict[str, Any]] = []
    for i in range(1, num_accounts + 1):
        acct_name = f"user{i:03d}@example.test"
        work_start = rng.choice([6, 7, 8, 9, 10])
        work_end = min(22, work_start + rng.choice([8, 9, 10]))
        primary_country = COUNTRIES[(i - 1) % len(COUNTRIES)]
        secondary_country = COUNTRIES[(i + 2) % len(COUNTRIES)]
        usual_countries = [primary_country] if (i % 3 != 0) else [primary_country, secondary_country]
        subnet = DOC_SUBNETS[i % len(DOC_SUBNETS)]
        host_octet = (i * 5) % 240 + 1
        usual_ip = _make_ip(subnet, host_octet)
        accounts.append(
            {
                "account": acct_name,
                "work_start": work_start,
                "work_end": work_end,
                "usual_countries": usual_countries,
                "usual_ip": usual_ip,
                "subnet": subnet,
            }
        )

    raw_events: list[tuple[dt.datetime, dict[str, Any], dict[str, Any]]] = []
    event_counter = 1

    def add_event(
        ts: dt.datetime,
        account: str,
        source_ip: str,
        country: str,
        outcome: str,
        scenario: str,
        is_attack: int,
    ) -> None:
        nonlocal event_counter
        eid = f"EVT-{event_counter:07d}"
        event_counter += 1
        ts_clean = ts.astimezone(dt.timezone.utc).replace(microsecond=0)
        ts_str = ts_clean.strftime("%Y-%m-%dT%H:%M:%SZ")
        row = {
            "event_id": eid,
            "timestamp_utc": ts_str,
            "account": account,
            "source_ip": source_ip,
            "country": country,
            "outcome": outcome,
        }
        truth = {
            "event_id": eid,
            "scenario": scenario,
            "is_attack": int(is_attack),
        }
        raw_events.append((ts_clean, row, truth))

    # Normal baseline activity across all days and accounts
    for day in range(days):
        day_start = start_dt + dt.timedelta(days=day)
        for acct in accounts:
            # 4 to 9 normal sign-ins per day per account
            n_events = rng.randint(4, 9)
            for _ in range(n_events):
                if rng.random() < 0.85:
                    hour = rng.randint(acct["work_start"], max(acct["work_start"], acct["work_end"] - 1))
                else:
                    hour = rng.randint(0, 23)
                minute = rng.randint(0, 59)
                second = rng.randint(0, 59)
                ts = day_start + dt.timedelta(hours=hour, minutes=minute, seconds=second)

                country = rng.choice(acct["usual_countries"])
                if rng.random() < 0.80:
                    ip = acct["usual_ip"]
                else:
                    ip = _make_ip(acct["subnet"], rng.randint(1, 250))

                # Occasional ordinary typo failure (~8%)
                outcome = "failure" if rng.random() < 0.08 else "success"
                add_event(ts, acct["account"], ip, country, outcome, "normal", 0)

    # Inject Scenario 1: Brute Force (concentrated failures in a 10-min window)
    # Injected on Day 4 (train), Day 9 (val), Day 12 (test)
    brute_days = [d for d in [3, 8, 11] if d < days]
    for idx, d in enumerate(brute_days):
        target_acct = accounts[(idx * 7) % len(accounts)]
        atk_ip = _make_ip("192.0.2.", 200 + idx)
        atk_country = "NL"
        base_ts = start_dt + dt.timedelta(days=d, hours=14, minutes=10)
        for k in range(16):
            ts = base_ts + dt.timedelta(seconds=k * 25)
            add_event(ts, target_acct["account"], atk_ip, atk_country, "failure", "brute_force", 1)

    # Inject Scenario 2: Password Spraying (1 failure per many accounts from 1 source IP)
    # Injected on Day 5 (train), Day 10 (val), Day 13 (test)
    spray_days = [d for d in [4, 9, 12] if d < days]
    for idx, d in enumerate(spray_days):
        spray_ip = _make_ip("198.51.100.", 150 + idx)
        spray_country = "DE"
        base_ts = start_dt + dt.timedelta(days=d, hours=11, minutes=5)
        sprayed_accounts = accounts[:35]
        for k, acct in enumerate(sprayed_accounts):
            ts = base_ts + dt.timedelta(seconds=k * 14)
            add_event(ts, acct["account"], spray_ip, spray_country, "failure", "password_spraying", 1)

    # Inject Scenario 3: Impossible Travel (success in distant country 4 mins after success in primary country)
    # Injected on Day 6 (train), Day 9 (val), Day 12 (test)
    travel_days = [d for d in [5, 8, 11] if d < days]
    for idx, d in enumerate(travel_days):
        acct = accounts[(idx * 11 + 2) % len(accounts)]
        first_country = "US"
        second_country = "JP"
        t1 = start_dt + dt.timedelta(days=d, hours=16, minutes=0)
        t2 = t1 + dt.timedelta(minutes=4)
        add_event(
            t1,
            acct["account"],
            _make_ip("203.0.113.", 50 + idx),
            first_country,
            "success",
            "impossible_travel",
            1,
        )
        add_event(
            t2,
            acct["account"],
            _make_ip("203.0.113.", 90 + idx),
            second_country,
            "success",
            "impossible_travel",
            1,
        )

    # Inject Scenario 4: Successful Login After Many Failures
    # Injected on Day 7 (train), Day 10 (val), Day 14 (test)
    after_fail_days = [d for d in [6, 9, 13] if d < days]
    for idx, d in enumerate(after_fail_days):
        acct = accounts[(idx * 13 + 4) % len(accounts)]
        atk_ip = _make_ip("192.0.2.", 220 + idx)
        atk_country = "BR"
        base_ts = start_dt + dt.timedelta(days=d, hours=3, minutes=20)
        for k in range(8):
            ts = base_ts + dt.timedelta(seconds=k * 30)
            add_event(ts, acct["account"], atk_ip, atk_country, "failure", "success_after_failures", 1)
        ts_win = base_ts + dt.timedelta(minutes=5)
        add_event(ts_win, acct["account"], atk_ip, atk_country, "success", "success_after_failures", 1)

    raw_events.sort(key=lambda item: (item[0], item[1]["event_id"]))
    events_out = [item[1] for item in raw_events]
    truth_out = [item[2] for item in raw_events]
    return events_out, truth_out


def write_dataset(
    events_path: str,
    truth_path: str,
    days: int = 14,
    num_accounts: int = 50,
    seed: int = 42,
    start_date: str = "2026-11-18T00:00:00Z",
) -> tuple[int, int]:
    """Write events CSV and separate ground_truth CSV to disk."""
    events, truth = generate_dataset(
        days=days,
        num_accounts=num_accounts,
        seed=seed,
        start_date=start_date,
    )
    os.makedirs(os.path.dirname(os.path.abspath(events_path)), exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(truth_path)), exist_ok=True)

    event_cols = ["event_id", "timestamp_utc", "account", "source_ip", "country", "outcome"]
    with open(events_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=event_cols)
        writer.writeheader()
        writer.writerows(events)

    truth_cols = ["event_id", "scenario", "is_attack"]
    with open(truth_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=truth_cols)
        writer.writeheader()
        writer.writerows(truth)

    return len(events), len(truth)
