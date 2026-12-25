# SecureLog AI

Detect suspicious sign-in activity in authentication logs, compare a transparent rule baseline against an unsupervised `IsolationForest` model on an unseen time period, and generate a safe HTML report plus a ranked CSV alert list for analyst review (`needs review`).

## Features
- **Reproducible Synthetic Log Generator (`securelog/generator.py`)**: Generates 14 days of sign-in activity across 50 accounts with injected *brute force*, *password spraying*, *impossible travel*, and *successful login after many failures* scenarios, keeping ground-truth labels in a separate file (`data/ground_truth.csv`).
- **Strict Log Parser (`securelog/parser.py`)**: Validates columns, ISO-8601 UTC timestamps, IP addresses, country codes, and outcomes; records line numbers for malformed or duplicate rows without mutating the input file.
- **10-Minute Window Feature Builder (`securelog/features.py`)**: Sorts events chronologically ($O(N \log N)$) and aggregates per-account counts of failures, successes, distinct source IPs, distinct countries, and off-hours events.
- **Rule Baseline + Isolation Forest (`securelog/rules.py`, `securelog/model.py`)**: Evaluates a deterministic threshold rule and an `IsolationForest` anomaly detector using time-based splits (Days 1–7 train, Days 8–10 validation threshold selection, Days 11–14 final test).
- **Safe Analyst Reporting (`securelog/report.py`, `templates/report.html`)**: Outputs `ranked_alerts.csv` and `report.html` using Jinja2 autoescaping so untrusted log strings (such as `<script>`) render as plain text.

## Quick Start

Requirements: Python 3.12 or newer.

### Windows (PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

If PowerShell blocks virtual-environment activation, use Command Prompt instead:

```bat
py -3.12 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

### Linux / macOS

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

The `requirements.txt` file is also provided for environments where a requirements file is preferred:

```bash
pip install -r requirements.txt
pip install -e . --no-deps
```

### Generate data, train the model, and analyze

Run these commands from the main `SecureLog_AI` project folder:

```bash
python -m securelog generate --events-out data/events.csv --truth-out data/ground_truth.csv
python -m securelog train --input data/events.csv --truth data/ground_truth.csv --model-out models/isolation_forest.joblib
python -m securelog analyze --input data/events.csv --truth data/ground_truth.csv --out report/
```

Open `report/report.html` in a web browser to view the results.

## Running Tests

```bash
python -m pytest -q
```

## Limitations & Ground Rules
- Uses synthetic data and RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) only; never scan or analyze unauthorized systems or real personal data.
- Flagged items are labeled `"needs review"` rather than confirmed attacks, because anomalous windows can include legitimate travel, typos, or operational changes.

## Documentation
- [Requirements](docs/01-requirements.md)
- [Architecture](docs/02-architecture.md)
- [Data and Model Card](docs/03-data-and-model.md)
- [Security](docs/04-security.md)
- [Testing](docs/05-testing.md)
- [CLI Reference](docs/06-cli.md)
- [Operations](docs/07-operations.md)
- [User Guide](docs/08-user-guide.md)
- [AI Usage](docs/ai-usage.md)
- [ADR 0001: Time-Based Split & Dual Rule/Model Triage](docs/adr/0001-choose-database.md)
