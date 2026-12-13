# End-to-end API tests: upload, detection, alert triage, incident, dashboard, REST ingestion, rules and Syslog.
import json
from app.models import AuditLog
from app.services.ingestion.jobs import process_pending
from app.workers.syslog_listener import Collector
from tests.conftest import login, make_source

ADMIN = ("admin", "AdminPassw0rd!234")
VIEWER = ("vera", "ViewerPassw0rd!1")
LOG = "\n".join(f"Dec 09 10:{i // 3:02d}:{(i % 3) * 20:02d} server01 sshd[1]: Failed password for admin from 203.0.113.50 port {40000 + i} ssh2" for i in range(10))
RANGE = {"since": "2026-12-09T00:00:00Z", "until": "2026-12-10T00:00:00Z"}


def auth(client, creds=ADMIN):
    csrf = login(client, *creds).json()["csrf_token"]
    return {"X-CSRF-Token": csrf}


def make_src_api(client, h, **kw):
    body = {"name": "linux-auth-01", "source_type": "linux", "method": "upload", "parser": "linux_auth", "simulated": True, **kw}
    r = client.post("/api/v1/sources", json=body, headers=h)
    assert r.status_code == 201, r.text
    return r.json()


def process(db_factory):
    with db_factory() as s:
        process_pending(s)


def test_full_analyst_workflow(client, db_factory):
    h = auth(client)
    src = make_src_api(client, h)
    up = client.post("/api/v1/ingest/files", headers=h, data={"source_id": src["id"]},
                     files=[("files", ("auth.log", LOG.encode(), "text/plain"))])
    assert up.status_code == 202
    # duplicate content is refused
    assert client.post("/api/v1/ingest/files", headers=h, data={"source_id": src["id"]}, files=[("files", ("auth.log", LOG.encode()))]).status_code == 409
    process(db_factory)
    job = client.get(f"/api/v1/ingest/jobs/{up.json()['jobs'][0]['job_id']}").json()
    assert job["status"] == "completed" and job["accepted_count"] == 10

    ev = client.get("/api/v1/events", params={**RANGE, "source_ip": "203.0.113.50"}).json()
    assert ev["total"] == 10
    detail = client.get(f"/api/v1/events/{ev['items'][0]['id']}").json()
    assert detail["raw_log"].startswith("Dec 09") and detail["alerts"]

    alerts = client.get("/api/v1/alerts", params={"rule_key": "ALX-003"}).json()
    assert alerts["total"] == 1
    aid = alerts["items"][0]["id"]
    d = client.get(f"/api/v1/alerts/{aid}").json()
    assert len(d["evidence"]) == 10 and d["context"]["definition"]["threshold"]["count"] == 10 and d["related_alerts"]

    me = client.get("/api/v1/auth/me").json()
    p = client.patch(f"/api/v1/alerts/{aid}", json={"status": "investigating", "assignee_id": me["id"], "severity": "high"}, headers=h)
    assert p.status_code == 200 and p.json()["assignee"] == "admin"
    assert client.post(f"/api/v1/alerts/{aid}/notes", json={"note": "Looks like a scan"}, headers=h).status_code == 201

    inc = client.post("/api/v1/incidents", json={"title": "SSH brute force on server01", "alert_ids": [aid]}, headers=h)
    assert inc.status_code == 201 and inc.json()["alert_count"] == 1 and "203.0.113.50" in inc.json()["affected_assets"]
    iid = inc.json()["id"]
    assert client.patch(f"/api/v1/incidents/{iid}", json={"status": "contained"}, headers=h).status_code == 200
    client.post(f"/api/v1/incidents/{iid}/notes", json={"note": "Blocked upstream by network team"}, headers=h)
    client.patch(f"/api/v1/incidents/{iid}", json={"status": "closed", "resolution_notes": "done"}, headers=h)
    full = client.get(f"/api/v1/incidents/{iid}").json()
    kinds = [t["type"] for t in full["timeline"]]
    assert "alert_linked" in kinds and "note" in kinds and kinds.count("status_change") == 2 and full["closed_at"]
    assert client.get(f"/api/v1/alerts/{aid}").json()["incidents"][0]["id"] == iid

    s = client.get("/api/v1/dashboard/summary", params={"range": "custom", **RANGE}).json()
    assert s["kpis"]["total_events"] == 10 and s["kpis"]["alerts"] >= 2 and s["kpis"]["active_incidents"] == 0
    assert s["contains_simulated_data"] and s["top_source_ips"]["items"][0] == {"ip": "203.0.113.50", "count": 10}
    assert sum(x["count"] for x in s["events_over_time"]) == 10 and s["range"]["timezone"] == "UTC"
    with db_factory() as db:
        acts = {a.action for a in db.query(AuditLog)}
    assert {"alert_updated", "incident_created", "incident_updated", "file_uploaded"} <= acts


def test_dashboard_empty_state(client):
    auth(client)
    s = client.get("/api/v1/dashboard/summary").json()
    assert s["kpis"]["total_events"] == 0 and s["events_over_time"] == [] and not s["contains_simulated_data"]


def test_viewer_rbac_across_new_endpoints(client):
    h = auth(client, VIEWER)
    assert client.get("/api/v1/alerts").status_code == 200  # read OK
    assert client.post("/api/v1/sources", json={"name": "x", "source_type": "linux", "method": "upload", "parser": "linux_auth"}, headers=h).status_code == 403
    assert client.post("/api/v1/api-keys", json={"name": "k"}, headers=h).status_code == 403
    assert client.post("/api/v1/incidents", json={"title": "t"}, headers=h).status_code == 403
    assert client.patch("/api/v1/rules/ALX-003", json={"enabled": False}, headers=h).status_code == 403
    assert client.get("/api/v1/events/export").status_code == 403
    assert client.post("/api/v1/ingest/files", headers=h, data={"source_id": "00000000-0000-0000-0000-000000000000"}, files=[("files", ("a.log", b"x"))]).status_code == 403


def test_unauthenticated_everything_401(client):
    for path in ("/api/v1/alerts", "/api/v1/events", "/api/v1/incidents", "/api/v1/rules", "/api/v1/sources", "/api/v1/dashboard/summary"):
        assert client.get(path).status_code == 401


def test_upload_validation(client):
    h = auth(client)
    src = make_src_api(client, h)
    def up(name, data):
        return client.post("/api/v1/ingest/files", headers=h, data={"source_id": src["id"]}, files=[("files", (name, data))])
    assert up("evil.exe", b"MZ").status_code == 422
    assert up("a.log", b"abc\x00def").status_code == 422
    assert up("a.log", b"\xff\xfe\xfa").status_code == 422
    assert up("../../etc/passwd.log", b"ok line").status_code == 202  # path stripped, not executed


def test_rest_ingestion_keys_and_validation(client, db_factory):
    h = auth(client)
    key = client.post("/api/v1/api-keys", json={"name": "collector"}, headers=h).json()
    raw, kid = key["api_key"], key["id"]
    assert raw not in json.dumps(client.get("/api/v1/api-keys").json())  # secret shown once only
    payload = {"source": {"name": "app-01", "type": "application"}, "events": [
        {"timestamp": "2026-12-09T10:15:21Z", "hostname": "server01", "event_type": "ssh_login_failed", "username": "admin", "source_ip": "192.168.1.50", "message": "Failed password for admin"}]}
    anon = client.post("/api/v1/ingest/batch", json=payload)
    assert anon.status_code == 401
    ok = client.post("/api/v1/ingest/batch", json=payload, headers={"X-API-Key": raw})
    assert ok.status_code == 202 and ok.json()["accepted"] == 1
    bad = client.post("/api/v1/ingest/batch", json={**payload, "events": [{"event_type": "x"}]}, headers={"X-API-Key": raw})
    assert bad.status_code == 422
    big = client.post("/api/v1/ingest/batch", json={**payload, "events": payload["events"] * 1001}, headers={"X-API-Key": raw})
    assert big.status_code == 422
    process(db_factory)
    assert client.get("/api/v1/events", params={**RANGE}).json()["total"] == 1
    one = client.post("/api/v1/ingest/events", json={"source": payload["source"], "event": payload["events"][0]}, headers={"X-API-Key": raw})
    assert one.status_code == 202
    process(db_factory)
    assert client.get("/api/v1/events", params={**RANGE}).json()["total"] == 1  # duplicate handled (idempotent)
    client.post(f"/api/v1/api-keys/{kid}/revoke", headers=h)
    assert client.post("/api/v1/ingest/batch", json=payload, headers={"X-API-Key": raw}).status_code == 401


def test_api_key_rate_limit(client):
    h = auth(client)
    raw = client.post("/api/v1/api-keys", json={"name": "slow", "rate_limit_per_min": 2}, headers=h).json()["api_key"]
    payload = {"source": {"name": "a", "type": "generic"}, "event": {"timestamp": "2026-12-09T10:00:00Z", "event_type": "x"}}
    codes = [client.post("/api/v1/ingest/events", json=payload, headers={"X-API-Key": raw}).status_code for _ in range(3)]
    assert codes == [202, 202, 429]


def test_rules_validation_versioning_and_dry_run(client, db_factory):
    h = auth(client)
    src = make_src_api(client, h)
    client.post("/api/v1/ingest/files", headers=h, data={"source_id": src["id"]}, files=[("files", ("a.log", LOG.encode()))])
    process(db_factory)
    r = client.patch("/api/v1/rules/ALX-003", json={"definition": {"kind": "threshold", "match": {"event_type": ["ssh_login_failed"]},
                     "group_by": ["bogus"], "threshold": {"count": 0, "window_seconds": 5}}}, headers=h)
    assert r.status_code == 422 and len(r.json()["detail"]) >= 2
    assert client.patch("/api/v1/rules/ALX-004", json={"enabled": True}, headers=h).status_code == 422  # needs baseline
    rule = client.get("/api/v1/rules/ALX-003").json()
    d = {**rule["definition"], "threshold": {"count": 20, "window_seconds": 300}}
    up = client.patch("/api/v1/rules/ALX-003", json={"definition": d}, headers=h).json()
    assert up["version"] == rule["version"] + 1
    assert client.post("/api/v1/rules/ALX-003/test", json=RANGE, headers=h).json()["would_create_or_update"] == 0
    d["threshold"]["count"] = 10
    client.patch("/api/v1/rules/ALX-003", json={"definition": d}, headers=h)
    assert client.post("/api/v1/rules/ALX-003/test", json=RANGE, headers=h).json()["would_create_or_update"] == 1
    assert len(client.get("/api/v1/rules").json()) == 15
    with db_factory() as db:
        assert db.query(AuditLog).filter_by(action="rule_updated").count() == 2


def test_export_csv_injection_guard_and_audit(client, db_factory):
    h = auth(client)
    src = make_src_api(client, h, name="api2", method="rest", parser="json_generic", source_type="application")
    with db_factory() as db:
        from tests.conftest import run_ingest
        from app.models import LogSource
        s = db.get(LogSource, __import__("uuid").UUID(src["id"]))
        run_ingest(db, s, json.dumps([{"timestamp": "2026-12-09T10:00:00Z", "event_type": "x", "username": "=HYPERLINK(\"http://evil\")", "message": "+cmd"}]), method="rest")
    out = client.get("/api/v1/events/export", params={"format": "csv", **RANGE}).text
    assert "'=HYPERLINK" in out and ",'+cmd" in out
    assert client.get("/api/v1/events", params={"since": "2026-01-01T00:00:00Z", "until": "2026-12-01T00:00:00Z"}).status_code == 422  # unbounded range refused
    with db_factory() as db:
        assert db.query(AuditLog).filter_by(action="events_exported").count() == 1


def test_syslog_collector_registered_vs_unregistered(client, db_factory):
    with db_factory() as db:
        make_source(db, "fw-syslog", "linux", "syslog", "linux_auth", address="10.9.9.9")
    c = Collector(db_factory)
    for i in range(10):
        c.handle(f"<38>Dec 09 10:00:{i:02d} server01 sshd[1]: Failed password for root from 203.0.113.9 port {5000 + i} ssh2", "10.9.9.9")
    c.handle("<38>Dec 09 10:00:00 evil sshd[1]: hi", "6.6.6.6")
    c.handle("x" * 9000, "10.9.9.9")
    assert c.flush() == 1 and c.dropped == 2
    process(db_factory)
    auth(client)
    assert client.get("/api/v1/events", params=RANGE).json()["total"] == 10
    c.heartbeat()
    health = client.get("/api/v1/health").json()
    assert health["components"]["syslog_listener"] == "ok" and health["components"]["worker"] == "not_running"
