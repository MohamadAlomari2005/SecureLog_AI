# ADR 0001: Time-Based Splits and Dual Rule + Isolation Forest Triage

Status: Accepted

## Context
Authentication logs are chronological streams where future windows must not leak into past baselines or model training.

## Decision
Use strict time-based splits (Days 1–7 train, Days 8–10 validation, Days 11–14 test) and combine a transparent threshold rule baseline with an `IsolationForest` model, marking alerts as `"needs review"` with baseline feature comparisons.

## Consequences
Evaluations reflect realistic forward-in-time generalization without random-split leakage, while requiring analysts to review context rather than treating scores as automatic verdicts.
