# Troubleshooting
<!-- this is made by Adam Iskandar @adamiiskandr -->
| Symptom | Cause / fix |
|---|---|
| `docker compose up` says a variable is required | Fill `POSTGRES_PASSWORD`, `ALIXER_SECRET_KEY`, `ALIXER_ADMIN_PASSWORD` in `.env` |
| Backend exits: `secret_key ... at least 32 characters` | Use `openssl rand -hex 32` |
| Cannot log in as `admin` | Admin is created only when the users table is empty; the password is the *first* `ALIXER_ADMIN_PASSWORD`. Reset: Settings/User Management (another admin) → *Issue reset token*, or reset the DB volume in a lab |
| 429 after several logins | Per-account lockout (5 failures/15 min) or per-IP throttle (30/min); wait, or an admin issues a reset token |
| Dashboard shows 0 events | Default range is *last 24 h*; demo data is dated 2026-12-09 → choose **Custom…** |
| Health: worker `not_running`/`stale` | Worker container down or DB unreachable: `docker compose logs worker`; jobs stay `pending` and resume automatically |
| Upload returns 409 | Identical file already ingested for that source (tick *force* via API `force=true`); events are de-duplicated regardless |
| Job `completed_with_errors` | Some lines were quarantined: open the job (`GET /ingest/jobs/{id}`) for line numbers and reasons; usually the wrong parser was chosen |
| No Syslog events | The sender IP must match a registered `syslog` source *as seen by the container* (Docker NAT can rewrite it); check `docker compose logs syslog` for "dropped … unregistered sender"; confirm port mapping |
| Windows rules never fire | Needs exported fields (EventID, TimeCreated, TargetUserName, IpAddress, SubStatus, GroupName/ScriptBlockText) and audit policies enabled — see `docs/detection-rules.md` |
| Threat-intel status `quota_exceeded` / `timeout` / `auth_error` | Provider limit, network egress blocked, or wrong key. Results are cached; failures are retried after 5 minutes and never treated as a verdict |
| Private/lab IPs not enriched | By design: non-public addresses are never sent to external providers. Use local indicators |
| Browser shows "CSRF validation failed" | Session expired or cookie blocked; sign in again. API clients must send `X-CSRF-Token` from the login response |
| UI cannot reach API behind a proxy | Proxy `/api` to the backend; set `ALIXER_CORS_ORIGINS` only if UI and API are on different origins |
