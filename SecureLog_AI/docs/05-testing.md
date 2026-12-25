# Testing (`05-testing.md`)

- **Hand-Checked 20-Event Fixture**: Verifies exact failure/success/source/country counts and 10-minute window boundaries.
- **Parser & Edge Cases**: Tests empty files, malformed timestamps/IPs/outcomes, duplicate `event_id`s, and immutability of input files.
- **XSS Escaping**: Tests that `<script>alert(1)</script>` renders safely as text in HTML output.
- **Model Smoke & CLI Integration**: Tests `IsolationForest` training/scoring, time splits, and `python -m securelog analyze`.
- **CI**: Automated on push and pull requests via `.github/workflows/ci.yml` (`pytest -q`).
