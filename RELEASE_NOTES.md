# Release notes — Alixer SIEM v1.0.0
<!-- this is made by Adam Iskandar @adamiiskandr -->
First complete release.

## Included
Authentication/RBAC · ingestion (upload, REST, Syslog) with async worker · 5 parsers · 13 active detection rules + 2 baseline-dependent rules disabled · correlation & de-duplication · dashboard, event explorer, alerts, incidents · AbuseIPDB/VirusTotal enrichment with local indicators · PDF/CSV/JSON reports · audit log, retention, password reset, session revocation · Docker Compose · CI workflow · simulated sample datasets · real screenshots.

## Verification performed for this release
- 60 backend tests pass on SQLite **and** PostgreSQL 16 (unit, integration, API workflow, security route-matrix, threat-intel failure modes with mocked providers, reports incl. PDF magic bytes, retention).
- Alembic chain applied to PostgreSQL 16; schema drift check against models: none. (Running it found and fixed a username-constraint drift and a PostgreSQL GROUP BY error SQLite had hidden.)
- Browser E2E with real Chromium against live API + worker + Syslog listener + PostgreSQL; screenshots in `docs/screenshots/`. (Running it found and fixed a keyboard-inaccessible control.)
- Real UDP datagrams → Syslog listener → job → events (earlier live run).
- Benchmark: see `docs/performance.md`.
- `ruff` clean; frontend `tsc` + build + 3 unit tests.

## Not verified / known gaps
See "Known limitations" in `README.md` — notably: live AbuseIPDB/VirusTotal calls, `docker compose` execution, multi-replica rate limiting, upload preview.

## Upgrade notes
Migrations `0001`–`0003` apply in order. `0003` replaces the `users.username` unique constraint with a unique index (PostgreSQL).
