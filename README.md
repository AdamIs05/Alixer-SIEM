# Alixer SIEM — v1.0.0

<!-- this is made by Adam Iskandar @adamiiskandr -->

**See the Threat. Understand the Risk. Take Action.**

A Python/FastAPI + React/TypeScript Security Information & Event Management platform. It ingests logs (file upload, REST API,
Syslog UDP/TCP), parses and normalizes them while preserving the raw evidence, evaluates explainable detection rules, correlates
related activity into alerts and incidents, enriches IPs with optional threat intelligence, and reports on it all.

**Detection-only by design:** v1.0 never blocks IPs, isolates hosts, disables accounts or executes commands.
Not a replacement for a commercial SIEM; built as a credible, reproducible lab/portfolio platform.

![Dashboard](docs/screenshots/02-dashboard.png)

## Features
| Area | What it does |
|---|---|
| Ingestion | `.log .txt .json .jsonl .csv` upload, REST single/batch with revocable rate-limited API keys, Syslog RFC 3164/5424 over UDP+TCP, async worker, per-job status, quarantine of malformed records, de-duplication |
| Parsing | Linux auth, Windows Security (JSON/CSV export), firewall/network key=value, generic syslog, generic JSON; UTC normalization; original timestamp/zone assumptions recorded; nothing invented |
| Detection | 13 active rules (ALX-001…015; 004/013 need baselines), threshold / sequence / indicator-match kinds, tunable + versioned + audited, dry-run testing, suppression that never discards evidence |
| Workflow | Alert triage (status, assignee, severity changes, notes), incidents with timeline, correlated-alert view, event explorer with raw-vs-normalized view and CSV/JSON export |
| Threat intel | AbuseIPDB + VirusTotal adapters, encrypted server-side keys, caching, quota/timeout/auth handling, local indicators; external data labelled as context, failures never imply malicious/safe |
| Reports | Summary, top threat sources, authentication, critical alerts, incident, source health — PDF / CSV / JSON, UTC-labelled, simulated-data flagged |
| Security | Argon2id, HttpOnly+SameSite cookie, CSRF, server-side RBAC (4 roles), login lockout + per-IP throttle, session revocation, password reset/change, audit log, retention, security headers |

## Quick start
```bash
cp .env.example .env              # set POSTGRES_PASSWORD, ALIXER_SECRET_KEY (openssl rand -hex 32), ALIXER_ADMIN_PASSWORD
docker compose up --build         # db, backend, worker, syslog listener, frontend
docker compose exec backend python -m app.services.demo     # load SIMULATED demo data
```
Open http://localhost:5173 and sign in as `admin` with `ALIXER_ADMIN_PASSWORD`. The demo data is dated **2026-12-09**, so choose a
custom range on the dashboard that covers it. API docs: http://localhost:8000/docs. Details: [docs/installation.md](docs/installation.md).

## Architecture
```mermaid
flowchart LR
  F[File upload] --> API
  R[REST + API key] --> API
  S[Syslog UDP/TCP] --> L[Syslog listener]
  API[FastAPI] -->|ingestion_jobs| DB[(PostgreSQL)]
  L -->|ingestion_jobs| DB
  DB --> W[Worker: parse → normalize → dedup → store → detect → correlate → alert]
  W --> DB
  DB --> API --> UI[React SOC UI]
  API -. cached lookups .-> TI[AbuseIPDB / VirusTotal]
```
More in [docs/architecture.md](docs/architecture.md); rules in [docs/detection-rules.md](docs/detection-rules.md); API in [docs/api.md](docs/api.md).

## Verified results
Everything below was executed, not assumed (details and commands in [docs/performance.md](docs/performance.md) and [RELEASE_NOTES.md](RELEASE_NOTES.md)):

| Check | Result |
|---|---|
| Backend tests (unit, integration, API, security, E2E-API) | **60 passed** on SQLite **and** on PostgreSQL 16 |
| Frontend | type-check + production build clean; 3 unit tests pass |
| Browser E2E (`scripts/e2e_ui.py`, real Chromium → live API/worker/Syslog/PostgreSQL) | login → dashboard → alert → triage → incident → events → threat intel → report/PDF → logout: **passed** |
| Migrations | applied to a real PostgreSQL 16; zero drift vs. the models |
| Performance (1 vCPU, PostgreSQL 16 on the same host) | 10,000 events parsed+stored+detected in **3.4 s** (~2,900 ev/s); dashboard median **34 ms** |
| Lint | `ruff` clean |

## Screenshots (captured from the running app by the E2E script)
| | | |
|---|---|---|
| ![Alerts](docs/screenshots/03-alerts.png) | ![Alert detail](docs/screenshots/04-alert-detail.png) | ![Incident](docs/screenshots/05-incident.png) |
| ![Events](docs/screenshots/06-events.png) | ![Threat intel](docs/screenshots/07-threat-intel.png) | ![Rules](docs/screenshots/08-rules.png) |
| ![Sources](docs/screenshots/09-sources.png) | ![Report](docs/screenshots/10-report.png) | ![Audit](docs/screenshots/12-settings-audit.png) |

## Testing
```bash
cd backend && pip install -r requirements.txt && pytest                  # SQLite
TEST_PG_URL=postgresql+psycopg://user:pw@host/db pytest                  # PostgreSQL (recreates tables!)
cd frontend && npm install && npm test && npm run build
BASE_URL=http://localhost:5173 ADMIN_PASSWORD=... python scripts/e2e_ui.py   # needs: pip install playwright && playwright install chromium
ALIXER_DATABASE_URL=... ALIXER_SECRET_KEY=... python scripts/benchmark.py 10000   # scratch DB only
```

## Design decisions
- **Queue:** the worker polls the durable PostgreSQL `ingestion_jobs` table (restartable; stale jobs are re-queued) instead of Redis — fewer moving parts, same guarantees for this scale. Redis is not deployed.
- **Styling:** plain CSS (dark navy/cyan, text+icon severity labels) instead of Tailwind; no Lucide icon dependency.
- **Rule URLs** use the rule key (`/rules/ALX-003`).
- **Password reset** is admin-issued one-time token (no SMTP in v1.0).
- **Upload preview** (spec: "where practical") is not implemented.

## Known limitations
- Threat-intel adapters are tested against mocked provider responses; they were **not** exercised against the live AbuseIPDB/VirusTotal APIs (no network/keys in the build environment). Verify with your own keys via Threat Intel → Test.
- `docker compose` itself was not run in the build environment (no Docker daemon); the same code was verified against a real PostgreSQL 16, real sockets and a real browser instead. CI (`.github/workflows/ci.yml`) runs the suite against PostgreSQL.
- API-key and login rate limiters are in-process memory (one API replica). Use a shared store before scaling out.
- Identical raw lines from one source collapse into a single event (idempotency trade-off).
- RFC 3164 timestamps carry no year/zone: receive-year and UTC are assumed and recorded in event metadata.
- Syslog accepts only registered sender IPs; UDP is lossy/unauthenticated. See [docs/security.md](docs/security.md).
- ALX-004 and ALX-013 are present but unavailable (need baselines). Windows coverage depends on exported JSON/CSV fields.
- Performance figures come from a 1-vCPU sandbox with a small dataset; they are acceptance measurements, not capacity claims.
- Correlation links by shared IP/host and time; it never asserts causation.

License: MIT (see `LICENSE`).
