# Architecture
<!-- this is made by Adam Iskandar @adamiiskandr -->
```mermaid
flowchart TB
  subgraph Sources
    U[File upload] ; RC[REST client] ; SY[Syslog senders]
  end
  U --> API ; RC -->|X-API-Key| API
  SY -->|UDP/TCP| SL[syslog service]
  API[backend: FastAPI] -->|enqueue + 202| J[(ingestion_jobs)]
  SL -->|enqueue| J
  J --> W[worker]
  W --> P[parsers → normalizer → dedup]
  P --> E[(events + raw_log)] ; P -->|bad lines| Q[(ingestion_errors / quarantine)]
  E --> D[detection engine] --> A[(alerts + alert_events)]
  A --> C[correlation] --> I[(incidents)]
  TI[(threat_intelligence cache)] --> D
  API --> UI[React UI]
```
**Components:** `backend` (API, auth, RBAC, queries, reports), `worker` (job processing, detection, daily retention), `syslog` (collector → jobs), `db` (PostgreSQL), `frontend`. All ingestion paths share one pipeline; the API acknowledges (202) without waiting for processing.

**Durability:** jobs are rows (`pending → running → completed | completed_with_errors | failed`); a worker crash leaves a `running` row that is re-queued after 10 min (max 3 attempts). Health uses worker/syslog heartbeats, so a dead service shows as `stale`/`not_running` rather than "ok".

**Detection semantics** (`services/detection/engine.py`): windows are `[t, t+window)`; a group fires when a window's count (or distinct-value count) ≥ threshold; evaluation uses *event* time, so late events are handled by re-evaluating the affected range; evidence links are unique per (alert, event) → re-runs are idempotent; episodes closer than the suppression interval merge into one open alert and no evidence is dropped; resolved/false-positive alerts are not reopened (new activity creates a new alert). Rule kinds: `threshold`, `sequence` (failures then success, same group), `indicator_match` (events involving a flagged IP).

**Correlation** links alerts by shared source IP/indicator/host within one hour and says so; it does not claim causation.

**Data model:** see `backend/app/models/__init__.py` and `backend/alembic/versions/`. Key tables: users, roles, log_sources, ingestion_jobs, ingestion_errors, events, detection_rules, alerts, alert_events, incidents, incident_alerts, investigation_notes, threat_intelligence, provider_credentials, api_keys, audit_logs, password_reset_tokens, revoked_tokens, service_heartbeats.
