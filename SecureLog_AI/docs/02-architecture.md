# Architecture (`02-architecture.md`)

## Pipeline Overview
```mermaid
flowchart LR
    A[generator.py] --> B[data/events.csv & ground_truth.csv]
    B --> C[parser.py]
    C --> D[features.py: 10-min windows]
    D --> E[rules.py: Rule Baseline]
    D --> F[model.py: IsolationForest]
    E --> G[report.py: HTML + CSV]
    F --> G
```

## Complexity & Design Trade-Offs
- **Sorting + Window Grouping ($O(N \log N)$ vs $O(N^2)$)**: Sorting $N$ events by timestamp takes $O(N \log N)$ and grouping into 10-minute buckets takes $O(N)$, avoiding an $O(N^2)$ pairwise scan across windows.
- **Rule + Unsupervised Model Together**: Deterministic rules catch high-certainty thresholds immediately, while `IsolationForest` captures multi-feature combinations without needing labeled attack training data.
