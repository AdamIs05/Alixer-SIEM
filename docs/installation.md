# Installation
<!-- this is made by Adam Iskandar @adamiiskandr -->
## Requirements
Docker Engine 24+ with Compose v2, ~2 GB RAM, free ports 5173 (UI), 8000 (API), 5514 udp+tcp (Syslog). PostgreSQL is **not** published to the host.

## Steps
1. `cp .env.example .env` and set **all three required values**: `POSTGRES_PASSWORD`, `ALIXER_SECRET_KEY` (≥32 chars, e.g. `openssl rand -hex 32`), `ALIXER_ADMIN_PASSWORD` (≥12 chars; used only to create the first admin when no users exist).
2. `docker compose up --build -d` — the backend applies Alembic migrations on start; worker and syslog start once the API is healthy.
3. Load demo data (optional, **simulated**): `docker compose exec backend python -m app.services.demo`
4. Browse to http://localhost:5173, user `admin`. Check **Settings → System health**: api, database, queue, worker and syslog_listener should show ✔ ok.

## First use
- **Log Sources → Register source** (admin), then **Upload** a log; watch *Recent ingestion jobs*. Pick the parser matching the log format.
- **REST:** Settings → API keys → create key (shown once), then see `docs/api.md`.
- **Syslog:** register a source with method `syslog` and the *sender IP* as address. Send a test:
  `logger -n <host> -P 5514 -d "test"` or `echo '<38>Dec 09 10:00:00 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2' | nc -u -w1 <host> 5514`.
  To use the standard port, map `514:5514` in `docker-compose.yml`.
- **Threat intel:** Threat Intel → paste an AbuseIPDB and/or VirusTotal key → *Test*.

## Production notes
Set `ALIXER_COOKIE_SECURE=true` and terminate TLS in a reverse proxy (see `docs/security.md`). Do not commit `.env`. Back up the `pgdata` volume (see `docs/security.md`).

## Upgrade
`git pull && docker compose up --build -d` (migrations run automatically). Rotating `ALIXER_SECRET_KEY` signs everyone out and makes stored provider keys undecryptable — re-enter them.
