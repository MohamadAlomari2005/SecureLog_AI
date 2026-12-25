# User Guide (`08-user-guide.md`)

1. Generate or provide a CSV authentication log containing `event_id,timestamp_utc,account,source_ip,country,outcome`.
2. Run `python -m securelog analyze --input <path-to-csv> --out report/`.
3. Open `report/report.html` in a browser to inspect charts, detector test metrics, and ranked alerts (`needs review`), or open `report/ranked_alerts.csv` for spreadsheet triage.
