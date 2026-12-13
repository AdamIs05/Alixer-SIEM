# Tests for login, lockout, CSRF, role restrictions and audit records.
from app.models import AuditLog
from tests.conftest import login

ADMIN = ("admin", "AdminPassw0rd!234")
VIEWER = ("vera", "ViewerPassw0rd!1")
NEW_USER = {"username": "ana", "email": "ana@example.com", "password": "Str0ngPassword!77", "role": "soc_analyst"}


def test_unauthenticated_is_401(client):
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/users").status_code == 401


def test_login_success_sets_httponly_cookie(client):
    r = login(client, *ADMIN)
    assert r.status_code == 200
    assert "httponly" in r.headers["set-cookie"].lower()
    assert "password" not in r.text.lower()
    assert client.get("/api/v1/auth/me").json()["role"] == "administrator"


def test_bad_credentials_generic_for_unknown_and_wrong_password(client):
    a = login(client, "admin", "wrong-password")
    b = login(client, "nobody", "wrong-password")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_lockout_after_repeated_failures(client):
    for _ in range(5):
        login(client, "vera", "bad")
    assert login(client, "vera", VIEWER[1]).status_code == 429


def test_viewer_denied_admin_endpoints(client):
    csrf = login(client, *VIEWER).json()["csrf_token"]
    assert client.get("/api/v1/users").status_code == 403
    r = client.post("/api/v1/users", json=NEW_USER, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 403


def test_csrf_required_on_state_change(client):
    login(client, *ADMIN)
    assert client.post("/api/v1/users", json=NEW_USER).status_code == 403
    assert client.post("/api/v1/users", json=NEW_USER, headers={"X-CSRF-Token": "wrong"}).status_code == 403


def test_admin_creates_user_and_audit_written(client, db_factory):
    csrf = login(client, *ADMIN).json()["csrf_token"]
    r = client.post("/api/v1/users", json=NEW_USER, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 201 and "password" not in r.text
    assert client.post("/api/v1/users", json=NEW_USER, headers={"X-CSRF-Token": csrf}).status_code == 409
    with db_factory() as s:
        actions = {a.action for a in s.query(AuditLog)}
    assert {"login_success", "user_created"} <= actions


def test_weak_password_rejected(client):
    csrf = login(client, *ADMIN).json()["csrf_token"]
    r = client.post("/api/v1/users", json={**NEW_USER, "password": "short"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 422


def test_admin_cannot_self_demote(client):
    csrf = login(client, *ADMIN).json()["csrf_token"]
    me = client.get("/api/v1/auth/me").json()
    r = client.patch(f"/api/v1/users/{me['id']}", json={"role": "viewer"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400


def test_logout_and_health(client):
    csrf = login(client, *ADMIN).json()["csrf_token"]
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
    assert client.get("/api/v1/auth/me").status_code == 401
    h = client.get("/api/v1/health").json()
    assert h["components"]["database"] == "ok" and h["components"]["worker"] == "not_running"


def test_session_endpoint_restores_csrf(client):
    first = login(client, *ADMIN).json()["csrf_token"]
    s = client.get("/api/v1/auth/session").json()
    assert s["csrf_token"] == first and s["user"]["username"] == "admin"
