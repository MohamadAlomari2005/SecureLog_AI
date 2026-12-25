# Requirements (`01-requirements.md`)

## Analyst Story
As a security analyst, I want ranked sign-in alerts with clear feature comparisons against each account's normal baseline and a `"needs review"` status so that I can investigate the highest-risk windows first.

## Functional Requirements
- **FR-01 (Reproducible Log Generation)**: Generate 14 days of sign-in events for 50 accounts with a fixed random seed, injecting brute force, password spraying, impossible travel, and successful login after many failures on known days, while storing labels (`scenario`, `is_attack`) in a separate ground-truth file.
- **FR-02 (Strict Parsing)**: Validate schema, ISO-8601 timestamps, IP addresses, country codes, and outcomes; report bad/duplicate rows with line numbers while continuing on valid rows without modifying the input file.
- **FR-03 (10-Minute Window Features)**: Sort events chronologically and aggregate per account per 10-minute window: `failure_count`, `success_count`, `distinct_sources`, `distinct_countries`, and `off_hours_count`.
- **FR-04 (Rule Baseline & Isolation Forest)**: Evaluate a rule baseline and an `IsolationForest` model on identical windows using a strict time-based split (Days 1–7 train, Days 8–10 validation, Days 11–14 test), reporting precision, recall, F1, and confusion matrices.
- **FR-05 (Ranked Alerts & Safe Reports)**: Produce `ranked_alerts.csv` and `report.html` with Jinja2 autoescaping enabled and feature comparisons to account medians.

## Non-Functional / Quality Requirements
- **NFR-01 (Performance)**: Analyze 100,000 events in under 10 seconds on a standard laptop.
- **NFR-02 (Safety & Edge Cases)**: Escape all HTML report values so `<script>` renders as plain text; enforce file size limits; handle empty files, duplicate event IDs, and unsorted rows gracefully.
- **NFR-03 (Reproducibility & CI)**: All `pytest` tests pass in GitHub Actions and metrics reproduce from a clean environment.
