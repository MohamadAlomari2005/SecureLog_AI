# CLI Reference (`06-cli.md`)

- **Generate dataset**:
  `python -m securelog generate --events-out data/events.csv --truth-out data/ground_truth.csv`
- **Train model artifact**:
  `python -m securelog train --input data/events.csv --truth data/ground_truth.csv --model-out models/isolation_forest.joblib`
- **Analyze logs and produce reports**:
  `python -m securelog analyze --input data/events.csv --truth data/ground_truth.csv --out report/`
  Produces `report/report.html` and `report/ranked_alerts.csv`.
