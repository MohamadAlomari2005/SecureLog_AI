"""Strict streaming CSV/log parser that collects malformed row errors without mutating input."""

from __future__ import annotations

import csv
import datetime as dt
import ipaddress
import os
from dataclasses import dataclass, field
from typing import Any


REQUIRED_COLUMNS = [
    "event_id",
    "timestamp_utc",
    "account",
    "source_ip",
    "country",
    "outcome",
]
ALLOWED_OUTCOMES = {"success", "failure"}
DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MB


@dataclass
class ParseErrorItem:
    line_number: int
    reason: str
    raw_snippet: str


@dataclass
class ParseResult:
    events: list[dict[str, Any]] = field(default_factory=list)
    errors: list[ParseErrorItem] = field(default_factory=list)
    total_rows_read: int = 0
    duplicate_event_ids: int = 0


def parse_iso8601_utc(value: str) -> dt.datetime:
    """Parse an ISO-8601 timestamp and normalize to timezone-aware UTC."""
    text = value.strip()
    if not text:
        raise ValueError("empty timestamp")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    else:
        parsed = parsed.astimezone(dt.timezone.utc)
    return parsed


def _validate_ip(ip_str: str) -> str:
    candidate = ip_str.strip()
    if not candidate:
        raise ValueError("empty source_ip")
    ipaddress.ip_address(candidate)
    return candidate


def parse_events_file(
    file_path: str,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ParseResult:
    """Validate every row of a log CSV file, record line errors, and keep valid rows."""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Input file not found: {file_path}")

    file_size = os.path.getsize(file_path)
    if file_size > max_bytes:
        raise ValueError(
            f"Input file size ({file_size} bytes) exceeds maximum allowed ({max_bytes} bytes)"
        )

    result = ParseResult()
    if file_size == 0:
        return result

    seen_ids: set[str] = set()

    with open(file_path, "r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            return result

        normalized_header = [col.strip() for col in header]
        if normalized_header != REQUIRED_COLUMNS:
            raise ValueError(
                f"Invalid header columns. Expected {REQUIRED_COLUMNS}, got {normalized_header}"
            )

        for line_num, row in enumerate(reader, start=2):
            result.total_rows_read += 1
            snippet = ",".join(row)[:160]

            if len(row) != len(REQUIRED_COLUMNS):
                result.errors.append(
                    ParseErrorItem(
                        line_number=line_num,
                        reason=f"expected {len(REQUIRED_COLUMNS)} columns, got {len(row)}",
                        raw_snippet=snippet,
                    )
                )
                continue

            event_id = row[0].strip()
            ts_raw = row[1].strip()
            account = row[2].strip()
            ip_raw = row[3].strip()
            country = row[4].strip().upper()
            outcome = row[5].strip().lower()

            if not event_id:
                result.errors.append(
                    ParseErrorItem(
                        line_number=line_num,
                        reason="missing event_id",
                        raw_snippet=snippet,
                    )
                )
                continue

            if event_id in seen_ids:
                result.duplicate_event_ids += 1
                result.errors.append(
                    ParseErrorItem(
                        line_number=line_num,
                        reason=f"duplicate event_id '{event_id}'",
                        raw_snippet=snippet,
                    )
                )
                continue

            if not account:
                result.errors.append(
                    ParseErrorItem(
                        line_number=line_num,
                        reason="missing account",
                        raw_snippet=snippet,
                    )
                )
                continue

            try:
                ts_dt = parse_iso8601_utc(ts_raw)
            except ValueError as exc:
                result.errors.append(
                    ParseErrorItem(
                        line_number=line_num,
                        reason=f"invalid timestamp_utc ({exc})",
                        raw_snippet=snippet,
                    )
                )
                continue

            try:
                valid_ip = _validate_ip(ip_raw)
            except ValueError as exc:
                result.errors.append(
                    ParseErrorItem(
                        line_number=line_num,
                        reason=f"invalid source_ip ({exc})",
                        raw_snippet=snippet,
                    )
                )
                continue

            if len(country) < 2 or not country.isalpha():
                result.errors.append(
                    ParseErrorItem(
                        line_number=line_num,
                        reason=f"invalid country code '{country}'",
                        raw_snippet=snippet,
                    )
                )
                continue

            if outcome not in ALLOWED_OUTCOMES:
                result.errors.append(
                    ParseErrorItem(
                        line_number=line_num,
                        reason=f"invalid outcome '{outcome}' (expected success or failure)",
                        raw_snippet=snippet,
                    )
                )
                continue

            seen_ids.add(event_id)
            result.events.append(
                {
                    "event_id": event_id,
                    "timestamp_utc": ts_dt,
                    "account": account,
                    "source_ip": valid_ip,
                    "country": country,
                    "outcome": outcome,
                }
            )

    return result
