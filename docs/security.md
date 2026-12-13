# Security, privacy and operations
<!-- this is made by Adam Iskandar @adamiiskandr -->
## Controls implemented (each covered by tests)
Argon2id hashing · HttpOnly + SameSite=Strict session cookie (`ALIXER_COOKIE_SECURE=true` behind TLS) · CSRF token bound to the signed session on every state-changing route (route-matrix test) · server-side RBAC on every route (route-matrix tests for anonymous and viewer) · per-account lockout + per-IP login throttle · server-side session revocation on logout and on password change · password policy (12+ chars, no username) · admin-issued one-time reset tokens (hash stored, 30 min, single use) · parameterized queries only; LIKE wildcards escaped · upload validation (extension, size, UTF-8, NUL bytes, path stripped, never executed) · request-size cap · CSV formula-injection guard on all exports · security headers + `no-store` + restrictive CORS · API keys and provider keys never returned (API keys stored as SHA-256; provider keys Fernet-encrypted with a key derived from `ALIXER_SECRET_KEY`) · secrets never written to logs/audit · audit log of auth, user/role, key, rule, alert, incident, export, report and retention actions · containers: non-root backend, `cap_drop: ALL`, `no-new-privileges`, DB not published.

## TLS (required outside a trusted lab)
Terminate TLS in a reverse proxy. Minimal Caddy example:
```
siem.example.com {
  handle /api/* { reverse_proxy backend:8000 }
  handle        { reverse_proxy frontend:5173 }
}
```
Then set `ALIXER_COOKIE_SECURE=true`. (The bundled frontend container runs the Vite server; serve the static `npm run build` output from the proxy for production.)

## Secure Syslog
UDP is lossy and unauthenticated; anyone who can reach the port can *attempt* to inject events. Alixer only accepts messages from IPs of registered `syslog` sources and drops (and counts) the rest, but source IPs can be spoofed on UDP. Restrict the port with firewall rules to known senders, prefer TCP, run it on a trusted/management network, or relay through a TLS-capable forwarder (rsyslog/syslog-ng with stunnel) for sensitive environments. Bind address: `ALIXER_SYSLOG_BIND`.

## Retention & deletion
Defaults: events 90 d, raw logs 30 d (raw text is replaced by a purge marker; normalized fields remain), ingestion errors 30 d, audit 365 d. **Events that are evidence for an alert are never purged** until the alert is removed. The worker sweeps daily; admins can dry-run/apply from Settings (`POST /admin/retention/run`). Configure with `ALIXER_RETENTION_*`. Avoid ingesting personal data you do not need; scrub real logs before sharing samples.

## Backup & restore
```bash
docker compose exec -T db pg_dump -U alixer -Fc alixer > alixer-$(date +%F).dump        # backup
docker compose stop backend worker syslog
docker compose exec -T db pg_restore -U alixer -d alixer --clean --if-exists < alixer-YYYY-MM-DD.dump   # restore
docker compose start backend worker syslog
```
Keep `ALIXER_SECRET_KEY` with the backup: without it stored provider keys cannot be decrypted (re-enter them) and sessions are invalidated.

## Scope reminder
Collect logs only from systems you are authorized to monitor. v1.0 is detection-only: no automatic blocking, isolation, account disabling or command execution exists in the code.
