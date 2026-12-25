# Data and Model Card (`03-data-and-model.md`)

## Schema & Ground Truth Separation
- **Events CSV (`data/events.csv`)**: `event_id`, `timestamp_utc` (ISO-8601 UTC), `account`, `source_ip` (RFC 5737 documentation ranges), `country`, `outcome` (`success` or `failure`).
- **Ground Truth CSV (`data/ground_truth.csv`)**: `event_id`, `scenario`, `is_attack` (`0` or `1`). Kept separate so attack labels never leak into features.

## Injected Scenarios
1. **Brute force**: Repeated failures for a single account in a short window.
2. **Password spraying**: Failures from a single source IP across many accounts.
3. **Impossible travel**: Successful logins from distant countries within a few minutes.
4. **Successful login after many failures**: A success event following multiple failed attempts.

## Time-Based Split (Never Random)
- **Train (Days 1–7)**: Fit `IsolationForest` with fixed `random_state`.
- **Validation (Days 8–10)**: Select anomaly score threshold on unseen validation windows.
- **Test (Days 11–14)**: Evaluate both rule baseline and `IsolationForest` once on unseen test windows using Precision, Recall, F1, and Confusion Matrix.

## Model Card Summary & Error Analysis
- **Model**: `sklearn.ensemble.IsolationForest` with persisted feature column order and library version metadata.
- **Key Limitations**: Unsupervised anomaly detection flags unusual legitimate behavior (e.g., travel or off-hours work) as false positives (`needs review`), and low-volume stealth attacks may be missed (`false negatives`).
