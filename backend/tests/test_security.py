# Security tests: route-by-route access checks, CSRF, headers, injection strings, session revocation, password flows and retention.
import hashlib
import re
from fastapi.routing import APIRoute
from app.main import create_app
from app.models import AuditLog, PasswordResetToken
from tests.conftest import login, make_source, run_ingest

ADMIN = ("admin", "AdminPassw0rd!234")
VIEWER = ("vera", "ViewerPassw0rd!1")
UUID = "00000000-0000-0000-0000-000000000001"
PUBLIC = {"/api/v1/health", "/api/v1/auth/login", "/api/v1/auth/password-reset/confirm", "/api/v1/ingest/events", "/api/v1/ingest/batch"}
VIEWER_OK_WRITES = {"/api/v1/auth/logout", "/api/v1/auth/change-password"}
ADMIN_ONLY_GETS = ("/api/v1/admin/", "/api/v1/api-keys", "/api/v1/events/export")


def routes():
    for r in create_app().routes:
        if isinstance(r, APIRoute) and r.path.startswith("/api/v1"):
            for m in r.methods - {"HEAD", "OPTIONS"}:
                yield m, re.sub(r"\{[^}]+\}", UUID, r.path).replace(f"/rules/{UUID}", "/rules/ALX-003"), r.path


def call(client, m, path, headers=None):
    return client.request(m, path, json={} if m != "GET" else None, headers=headers or {})


def test_every_protected_route_requires_authentication(client):
    n = 0
    for m, path, tmpl in routes():
        if tmpl in PUBLIC:
            continue
        n += 1
        assert call(client, m, path).status_code == 401, f"{m} {tmpl} reachable without auth"
    assert n > 40  # the matrix really covers the API surface


def test_viewer_cannot_write_or_reach_admin_routes(client):
    h = {"X-CSRF-Token": login(client, *VIEWER).json()["csrf_token"]}
    for m, path, tmpl in routes():
        if tmpl in PUBLIC or tmpl in VIEWER_OK_WRITES:
            continue
        if m == "GET" and not tmpl.startswith(ADMIN_ONLY_GETS) and tmpl != "/api/v1/users":
            continue
        assert call(client, m, path, h).status_code == 403, f"viewer allowed on {m} {tmpl}"


def test_all_state_changing_routes_enforce_csrf(client):
    login(client, *ADMIN)
    for m, path, tmpl in routes():
        if m == "GET" or tmpl in PUBLIC:
            continue
        assert call(client, m, path).status_code == 403, f"{m} {tmpl} lacks CSRF protection"


def test_security_headers_and_no_cors_for_foreign_origin(client):
    r = client.get("/api/v1/health")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store" and "default-src 'none'" in r.headers["content-security-policy"]
    ev = client.options("/api/v1/health", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    assert "access-control-allow-origin" not in ev.headers
    ok = client.options("/api/v1/health", headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_oversized_body_rejected_early(client):
    r = client.post("/api/v1/auth/login", content=b"x", headers={"Content-Length": str(200 * 1024 * 1024), "Content-Type": "application/json"})
    assert r.status_code == 413


def test_injection_strings_are_inert(client, db):
    login(client, *ADMIN)
    run_ingest(db, make_source(db), "Dec 09 10:00:00 server01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2")
    payloads = ["' OR '1'='1", "'; DROP TABLE events;--", "%' OR 1=1 --", "\\", "%", "_", "<script>alert(1)</script>"]
    rng = {"since": "2026-12-09T00:00:00Z", "until": "2026-12-10T00:00:00Z"}
    for p in payloads:
        for field in ("username", "source_ip", "hostname", "event_type", "q"):
            r = client.get("/api/v1/events", params={field: p, **rng})
            assert r.status_code == 200 and r.json()["total"] == 0, (field, p)
    assert client.get("/api/v1/events", params=rng).json()["total"] == 1  # table intact
    # a pasted '%' is a literal in free-text search, not a wildcard
    assert client.get("/api/v1/events", params={"q": "%", **rng}).json()["total"] == 0
    assert client.post("/api/v1/auth/login", json={"username": "admin' --", "password": "x"}).status_code == 401


def test_malformed_payloads_return_clean_4xx(client):
    h = {"X-CSRF-Token": login(client, *ADMIN).json()["csrf_token"]}
    for body in (None, [], "str", {"x": 1}):
        r = client.post("/api/v1/sources", json=body, headers=h)
        assert r.status_code == 422 and "Traceback" not in r.text
    r = client.post("/api/v1/auth/login", content=b"{not json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422
    assert client.get("/api/v1/events/not-a-uuid").status_code in (401, 422)


def test_login_ip_throttle(client):
    codes = [client.post("/api/v1/auth/login", json={"username": f"nobody{i}", "password": "x"}).status_code for i in range(32)]
    assert codes[:30] == [401] * 30 and codes[30:] == [429, 429]  # username spraying is capped per source IP


def test_logout_revokes_stolen_session(client):
    r = login(client, *ADMIN)
    token = client.cookies.get("alixer_session")
    h = {"X-CSRF-Token": r.json()["csrf_token"]}
    assert client.post("/api/v1/auth/logout", headers=h).status_code == 204
    client.cookies.set("alixer_session", token)  # attacker replays the old cookie
    assert client.get("/api/v1/auth/me").status_code == 401


def test_password_change_invalidates_other_sessions_and_enforces_policy(client):
    r = login(client, *VIEWER)
    old = client.cookies.get("alixer_session")
    h = {"X-CSRF-Token": r.json()["csrf_token"]}
    assert client.post("/api/v1/auth/change-password", json={"current_password": "wrong", "new_password": "NewStrongPass!99"}, headers=h).status_code == 400
    assert client.post("/api/v1/auth/change-password", json={"current_password": VIEWER[1], "new_password": "short"}, headers=h).status_code == 422
    assert client.post("/api/v1/auth/change-password", json={"current_password": VIEWER[1], "new_password": "vera-vera-vera-1"}, headers=h).status_code == 422  # contains username
    assert client.post("/api/v1/auth/change-password", json={"current_password": VIEWER[1], "new_password": "NewStrongPass!99"}, headers=h).status_code == 204
    client.cookies.set("alixer_session", old)
    assert client.get("/api/v1/auth/me").status_code == 401
    assert login(client, "vera", "NewStrongPass!99").status_code == 200


def test_admin_issued_password_reset_flow(client, db_factory):
    h = {"X-CSRF-Token": login(client, *ADMIN).json()["csrf_token"]}
    uid = [u for u in client.get("/api/v1/users").json() if u["username"] == "vera"][0]["id"]
    tok = client.post(f"/api/v1/users/{uid}/reset-token", headers=h).json()["token"]
    with db_factory() as db:
        row = db.query(PasswordResetToken).one()
        assert row.token_hash == hashlib.sha256(tok.encode()).hexdigest() and tok not in row.token_hash  # only the hash is stored
    client.cookies.clear()
    assert client.post("/api/v1/auth/password-reset/confirm", json={"token": "x" * 20, "new_password": "ResetPassword!55"}).status_code == 400
    assert client.post("/api/v1/auth/password-reset/confirm", json={"token": tok, "new_password": "weak"}).status_code == 422
    assert client.post("/api/v1/auth/password-reset/confirm", json={"token": tok, "new_password": "ResetPassword!55"}).status_code == 204
    assert client.post("/api/v1/auth/password-reset/confirm", json={"token": tok, "new_password": "ResetPassword!66"}).status_code == 400  # single use
    assert login(client, "vera", "ResetPassword!55").status_code == 200
    with db_factory() as db:
        assert {"password_reset_issued", "password_reset_completed"} <= {a.action for a in db.query(AuditLog)}


def test_no_secrets_in_responses_or_audit(client, db_factory):
    h = {"X-CSRF-Token": login(client, *ADMIN).json()["csrf_token"]}
    raw = client.post("/api/v1/api-keys", json={"name": "k"}, headers=h).json()["api_key"]
    blob = "".join(client.get(p).text for p in ("/api/v1/users", "/api/v1/api-keys", "/api/v1/admin/audit?limit=200", "/api/v1/admin/settings", "/api/v1/threat-intel/providers"))
    assert raw not in blob and "password_hash" not in blob and "AdminPassw0rd" not in blob and "secret_key" not in blob


def test_retention_dry_run_and_policy(client, db_factory, monkeypatch):
    from datetime import timedelta
    from app.models import Alert, AlertEvent, Event
    from app.utils.time import utcnow
    h = {"X-CSRF-Token": login(client, *ADMIN).json()["csrf_token"]}
    with db_factory() as db:
        src = make_source(db)
        run_ingest(db, src, "\n".join(f"Dec 09 10:00:{i:02d} server01 sshd[1]: Failed password for root from 203.0.113.9 port {i} ssh2" for i in range(12)))
        old = utcnow() - timedelta(days=400)
        evs = db.query(Event).order_by(Event.timestamp).all()
        for e in evs:
            e.timestamp = old
        db.commit()
        linked = {x for (x,) in db.query(AlertEvent.event_id)}
        assert len(linked) == 12  # all evidence of the brute-force alerts
        extra = Event(source_id=src.id, source_type="linux", received_at=old, timestamp=old, category="x", event_type="x", severity="low", message="m", raw_log="r", meta={}, parser_name="p", parser_version="1", dedup_hash="h1")
        db.add(extra)
        db.commit()
    dry = client.post("/api/v1/admin/retention/run?dry_run=true", headers=h).json()
    assert dry["dry_run"] and dry["result"]["events_deleted"] == 1  # alert evidence is never purged
    with db_factory() as db:
        assert db.query(Event).count() == 13
    real = client.post("/api/v1/admin/retention/run?dry_run=false", headers=h).json()["result"]
    with db_factory() as db:
        assert db.query(Event).count() == 12 and real["events_deleted"] == 1
        assert db.query(AuditLog).filter_by(action="retention_run").count() == 1
    assert client.get("/api/v1/admin/settings").json()["retention_days"]["events"] == 90
    assert client.get("/api/v1/admin/audit", params={"action": "retention_run"}).json()["total"] == 1
