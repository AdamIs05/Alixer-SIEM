# API reference

<!-- this is made by Adam Iskandar @adamiiskandr -->

Generated from the running application's OpenAPI document (`docs/openapi.json`). Live, interactive docs: `http://localhost:8000/docs`.

Conventions: all routes under `/api/v1`; session-cookie auth (HttpOnly, SameSite=Strict) with `X-CSRF-Token` on every state-changing request; REST ingestion uses `X-API-Key` instead. Lists are paginated with `limit`/`offset` (max 200) and return `{total, items}`. Errors are `{"detail": ...}`; 401 unauthenticated, 403 forbidden/CSRF, 422 validation, 429 rate limited. Times are UTC ISO-8601.

| Tag | Method | Path | Summary |
|---|---|---|---|
| admin | GET | `/api/v1/admin/audit` | Audit Log |
| admin | GET | `/api/v1/admin/settings` | Settings |
| admin | POST | `/api/v1/admin/retention/run` | Run Retention |
| alerts | GET | `/api/v1/alerts` | List Alerts |
| alerts | GET | `/api/v1/alerts/{alert_id}` | Get Alert |
| alerts | PATCH | `/api/v1/alerts/{alert_id}` | Patch Alert |
| alerts | POST | `/api/v1/alerts/{alert_id}/notes` | Add Note |
| auth | GET | `/api/v1/auth/me` | Me |
| auth | GET | `/api/v1/auth/session` | Session |
| auth | POST | `/api/v1/auth/change-password` | Change Password |
| auth | POST | `/api/v1/auth/login` | Login |
| auth | POST | `/api/v1/auth/logout` | Logout |
| auth | POST | `/api/v1/auth/password-reset/confirm` | Confirm Reset |
| dashboard | GET | `/api/v1/dashboard/summary` | Summary |
| events | GET | `/api/v1/events` | List Events |
| events | GET | `/api/v1/events/export` | Export Events |
| events | GET | `/api/v1/events/{event_id}` | Get Event |
| health | GET | `/api/v1/health` | Health |
| incidents | GET | `/api/v1/incidents` | List Incidents |
| incidents | GET | `/api/v1/incidents/{incident_id}` | Get Incident |
| incidents | PATCH | `/api/v1/incidents/{incident_id}` | Patch Incident |
| incidents | POST | `/api/v1/incidents` | Create Incident |
| incidents | POST | `/api/v1/incidents/{incident_id}/alerts` | Link Alerts |
| incidents | POST | `/api/v1/incidents/{incident_id}/notes` | Add Note |
| ingestion | GET | `/api/v1/api-keys` | List Keys |
| ingestion | GET | `/api/v1/ingest/jobs` | List Jobs |
| ingestion | GET | `/api/v1/ingest/jobs/{job_id}` | Get Job |
| ingestion | POST | `/api/v1/api-keys` | Create Key |
| ingestion | POST | `/api/v1/api-keys/{key_id}/revoke` | Revoke Key |
| ingestion | POST | `/api/v1/ingest/batch` | Ingest Batch |
| ingestion | POST | `/api/v1/ingest/events` | Ingest Event |
| ingestion | POST | `/api/v1/ingest/files` | Upload Files |
| reports | GET | `/api/v1/reports` | Generate |
| reports | GET | `/api/v1/reports/types` | Types |
| rules | GET | `/api/v1/rules` | List Rules |
| rules | GET | `/api/v1/rules/{rule_id}` | Get Rule |
| rules | PATCH | `/api/v1/rules/{rule_id}` | Patch Rule |
| rules | POST | `/api/v1/rules` | Create Rule |
| rules | POST | `/api/v1/rules/{rule_id}/test` | Test Rule |
| sources | GET | `/api/v1/sources` | List Sources |
| sources | GET | `/api/v1/sources/parsers` | Parsers |
| sources | PATCH | `/api/v1/sources/{source_id}` | Patch Source |
| sources | POST | `/api/v1/sources` | Create Source |
| threat-intel | DELETE | `/api/v1/threat-intel/indicators/{ind_id}` | Delete Local |
| threat-intel | DELETE | `/api/v1/threat-intel/providers/{provider}` | Remove Key |
| threat-intel | GET | `/api/v1/threat-intel/history` | History |
| threat-intel | GET | `/api/v1/threat-intel/indicators` | List Local |
| threat-intel | GET | `/api/v1/threat-intel/providers` | Providers |
| threat-intel | POST | `/api/v1/threat-intel/indicators` | Add Local |
| threat-intel | POST | `/api/v1/threat-intel/lookup` | Do Lookup |
| threat-intel | POST | `/api/v1/threat-intel/providers/{provider}/test` | Test Key |
| threat-intel | PUT | `/api/v1/threat-intel/providers/{provider}` | Set Key |
| users | GET | `/api/v1/users` | List Users |
| users | PATCH | `/api/v1/users/{user_id}` | Update User |
| users | POST | `/api/v1/users` | Create User |
| users | POST | `/api/v1/users/{user_id}/reset-token` | Issue Reset Token |

## Example: REST ingestion

```bash
curl -X POST http://localhost:8000/api/v1/ingest/batch \
  -H 'X-API-Key: alx_...' -H 'Content-Type: application/json' \
  -d '{"source":{"name":"linux-auth-01","type":"linux"},"events":[{"timestamp":"2026-12-09T10:15:21Z","hostname":"server01","event_type":"ssh_login_failed","username":"admin","source_ip":"192.168.1.50","message":"Failed password for admin"}]}'
# -> 202 {"job_id": "...", "accepted": 1, "status": "pending"}   (processing is asynchronous; poll GET /api/v1/ingest/jobs/{id})
```

`POST /ingest/events` takes `{source, event}` for a single event; `POST /ingest/batch` takes `{source, events[1..1000]}`. Identical payloads are de-duplicated (idempotent).
