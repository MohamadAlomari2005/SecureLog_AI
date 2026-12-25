# Security (`04-security.md`)

## Controls & Verification
- **XSS Prevention**: Jinja2 `select_autoescape(["html", "htm", "xml"])` is enabled in `securelog/report.py` so payloads like `<script>alert(1)</script>` appear as escaped plain text in `report.html`.
- **Input Size & Malformed Row Handling**: File size is checked before parsing, and invalid/duplicate rows are logged with line numbers without crashing or mutating raw input files.
- **Safe Synthetic Data**: Uses RFC 5737 test IP blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and synthetic `.test` accounts.
