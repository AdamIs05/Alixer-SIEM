# Tests for provider lookups (mocked), indicator-based alerts and every report type and format.
import csv
import io
import json
import httpx
import pytest
from sqlalchemy import select
from app.models import Alert, AuditLog, ProviderCredential, ThreatIntel
from app.services.enrichment import providers
from tests.conftest import login, make_source, run_ingest

ADMIN = ("admin", "AdminPassw0rd!234")
VIEWER = ("vera", "ViewerPassw0rd!1")
RANGE = {"since": "2026-12-09T00:00:00Z", "until": "2026-12-10T00:00:00Z"}
IP = "1.2.3.4"


def auth(client, creds=ADMIN):
    return {"X-CSRF-Token": login(client, *creds).json()["csrf_token"]}


@pytest.fixture
def mock_http(monkeypatch):
    state = {"calls": [], "abuse": (200, {"data": {"abuseConfidenceScore": 95, "totalReports": 40, "countryCode": "ZZ", "isp": "Example ISP"}}),
             "vt": (200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 50, "undetected": 20}, "reputation": -20, "as_owner": "Example AS"}}})}

    def handler(req: httpx.Request):
        state["calls"].append(str(req.url))
        which = "abuse" if "abuseipdb" in req.url.host else "vt"
        v = state[which]
        if isinstance(v, Exception):
            raise v
        return httpx.Response(v[0], json=v[1])
    monkeypatch.setattr(providers, "make_client", lambda: httpx.Client(transport=httpx.MockTransport(handler)))
    return state


def set_keys(client, h):
    for p in ("abuseipdb", "virustotal"):
        assert client.put(f"/api/v1/threat-intel/providers/{p}", json={"api_key": f"secret-key-{p}-12345"}, headers=h).status_code == 204


def lookup(client, h, ip=IP, force=False):
    r = client.post("/api/v1/threat-intel/lookup", json={"indicator": ip, "force": force}, headers=h)
    return r


def by(results):
    return {r["provider"]: r for r in results}


def test_credentials_server_side_encrypted_and_never_returned(client, db_factory):
    h = auth(client)
    set_keys(client, h)
    listing = client.get("/api/v1/threat-intel/providers").text
    assert "secret-key" not in listing and '"configured":true' in listing.replace(" ", "")
    with db_factory() as db:
        row = db.get(ProviderCredential, "abuseipdb")
        assert "secret-key" not in row.secret_encrypted
        assert "secret-key" not in json.dumps([a.meta for a in db.query(AuditLog)])
    assert client.delete("/api/v1/threat-intel/providers/abuseipdb", headers=h).status_code == 204
    assert [p for p in client.get("/api/v1/threat-intel/providers").json() if p["provider"] == "abuseipdb"][0]["configured"] is False


def test_lookup_ok_cached_and_force(client, mock_http):
    h = auth(client)
    set_keys(client, h)
    r = by(lookup(client, h).json()["results"])
    assert r["abuseipdb"]["flagged"] is True and r["abuseipdb"]["result"]["abuse_confidence_score"] == 95
    assert r["virustotal"]["flagged"] is True and "context" in r["abuseipdb"]["disclaimer"]
    n = len(mock_http["calls"])
    again = by(lookup(client, h).json()["results"])
    assert len(mock_http["calls"]) == n and again["abuseipdb"]["cached"] is True
    lookup(client, h, force=True)
    assert len(mock_http["calls"]) == n + 2
    assert client.get("/api/v1/threat-intel/history", params={"indicator": IP}).json()["total"] == 4


def test_failure_modes_never_infer_maliciousness(client, mock_http):
    h = auth(client)
    set_keys(client, h)
    mock_http["abuse"] = (429, {"message": "quota"})
    mock_http["vt"] = httpx.ReadTimeout("slow")
    r = by(lookup(client, h).json()["results"])
    assert r["abuseipdb"]["status"] == "quota_exceeded" and r["abuseipdb"]["flagged"] is None
    assert r["virustotal"]["status"] == "timeout" and r["virustotal"]["flagged"] is None
    mock_http["abuse"], mock_http["vt"] = (401, {}), (404, {})
    r = by(lookup(client, h, "5.6.7.8").json()["results"])
    assert r["abuseipdb"]["status"] == "auth_error" and r["virustotal"]["status"] == "not_found"
    assert r["virustotal"]["flagged"] is None  # absence of a record is not evidence of safety or of malice
    mock_http["abuse"] = (200, {"unexpected": "shape"})
    assert by(lookup(client, h, "9.9.9.9").json()["results"])["abuseipdb"]["status"] == "error"
    mock_http["vt"] = (500, {})
    assert by(lookup(client, h, "9.9.9.10").json()["results"])["virustotal"]["status"] == "error"


def test_private_ips_never_sent_externally_and_missing_credentials(client, mock_http):
    h = auth(client)
    r = by(lookup(client, h, IP).json()["results"])
    assert r["abuseipdb"]["status"] == "no_credentials" and mock_http["calls"] == []
    set_keys(client, h)
    r = by(lookup(client, h, "10.0.0.5").json()["results"])
    assert r["abuseipdb"]["status"] == "skipped_non_public" and mock_http["calls"] == []
    assert lookup(client, h, "not-an-ip").status_code == 422


def test_provider_test_endpoint_and_rbac(client, mock_http):
    h = auth(client)
    assert client.post("/api/v1/threat-intel/providers/abuseipdb/test", headers=h).status_code == 409
    set_keys(client, h)
    assert client.post("/api/v1/threat-intel/providers/abuseipdb/test", headers=h).json()["ok"] is True
    hv = auth(client, VIEWER)
    assert client.put("/api/v1/threat-intel/providers/abuseipdb", json={"api_key": "x" * 12}, headers=hv).status_code == 403
    assert lookup(client, hv).status_code == 403
    assert client.post("/api/v1/threat-intel/indicators", json={"indicator": IP}, headers=hv).status_code == 403


def test_alx010_fires_for_local_indicator_with_evidence(client, db_factory):
    h = auth(client)
    with db_factory() as db:
        src = make_source(db)
        run_ingest(db, src, "Dec 09 10:00:00 server01 sshd[1]: Failed password for root from 203.0.113.66 port 4000 ssh2\n"
                            "Dec 09 10:00:30 server01 sshd[1]: Failed password for root from 203.0.113.66 port 4001 ssh2")
        assert db.scalar(select(Alert).where(Alert.rule_key == "ALX-010")) is None  # nothing flagged yet
    r = client.post("/api/v1/threat-intel/indicators", json={"indicator": "203.0.113.66", "note": "lab C2 test"}, headers=h)
    assert r.status_code == 201
    a = client.get("/api/v1/alerts", params={"rule_key": "ALX-010"}).json()
    assert a["total"] == 1 and a["items"][0]["severity"] == "critical" and a["items"][0]["event_count"] == 2
    detail = client.get(f"/api/v1/alerts/{a['items'][0]['id']}").json()
    assert detail["enrichment"][0]["provider"] == "local" and "context, not proof" in detail["description"]
    assert client.post("/api/v1/threat-intel/indicators", json={"indicator": "bad"}, headers=h).status_code == 422
    # removing the indicator stops future matches (existing alert stays as evidence)
    iid = client.get("/api/v1/threat-intel/indicators").json()[0]["id"]
    assert client.delete(f"/api/v1/threat-intel/indicators/{iid}", headers=h).status_code == 204


def test_alx010_fires_for_flagged_external_lookup_on_new_events(client, db_factory, mock_http):
    h = auth(client)
    set_keys(client, h)
    lookup(client, h)  # flags 1.2.3.4 via mocked AbuseIPDB/VT
    with db_factory() as db:
        src = make_source(db, "api", "application", "rest", "json_generic")
        run_ingest(db, src, json.dumps([{"timestamp": "2026-12-09T10:00:00Z", "hostname": "web01", "event_type": "firewall_allow", "source_ip": "10.0.0.5", "destination_ip": IP}]), method="rest")
    al = client.get("/api/v1/alerts", params={"rule_key": "ALX-010"}).json()
    assert al["total"] == 1 and al["items"][0]["group_values"]["indicator"] == IP


# ---------------- reports ----------------
def seed_demo(db_factory):
    from pathlib import Path
    from app.services.demo import load
    with db_factory() as db:
        load(db, Path(__file__).resolve().parents[2] / "sample-data")


def test_all_report_types_formats_and_content(client, db_factory):
    seed_demo(db_factory)
    auth(client, VIEWER)  # viewers may read reports
    for t in ("summary", "top_threat_sources", "authentication", "critical_alerts", "source_health"):
        j = client.get("/api/v1/reports", params={"type": t, **RANGE}).json()
        assert j["period"]["since"].startswith("2026-12-09") and j["period"]["timezone"] == "UTC" and j["contains_simulated_data"] is True
        assert j["sections"] and j["generated_at"]
        pdf = client.get("/api/v1/reports", params={"type": t, "format": "pdf", **RANGE})
        assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF" and pdf.headers["content-type"] == "application/pdf"
        c = client.get("/api/v1/reports", params={"type": t, "format": "csv", **RANGE})
        assert c.status_code == 200 and list(csv.reader(io.StringIO(c.text)))[0][0] == "Report"
    s = client.get("/api/v1/reports", params={"type": "summary", **RANGE}).json()
    assert s["summary"]["total_events"] == 176 and dict(map(tuple, s["sections"][0]["rows"]))["critical"] == 2
    a = client.get("/api/v1/reports", params={"type": "authentication", **RANGE}).json()
    assert a["summary"]["failed_logins"] >= 30 and a["sections"][2]["rows"]


def test_incident_report_and_period_validation(client, db_factory):
    seed_demo(db_factory)
    h = auth(client)
    aid = client.get("/api/v1/alerts", params={"rule_key": "ALX-003"}).json()["items"][0]["id"]
    iid = client.post("/api/v1/incidents", json={"title": "Brute force", "alert_ids": [aid]}, headers=h).json()["id"]
    client.post(f"/api/v1/incidents/{iid}/notes", json={"note": "=SUM(1+1) injected"}, headers=h)
    r = client.get("/api/v1/reports", params={"type": "incident", "incident_id": iid}).json()
    assert r["summary"]["status"] == "open" and r["sections"][0]["rows"] and r["sections"][1]["rows"][0][2].startswith("=SUM")
    csvtxt = client.get("/api/v1/reports", params={"type": "incident", "incident_id": iid, "format": "csv"}).text
    assert "'=SUM(1+1) injected" in csvtxt  # formula injection neutralised
    assert client.get("/api/v1/reports", params={"type": "incident"}).status_code == 422
    assert client.get("/api/v1/reports", params={"type": "summary", "since": "2026-01-01T00:00:00Z", "until": "2026-12-01T00:00:00Z"}).status_code == 422
    assert client.get("/api/v1/reports", params={"type": "summary", "period": "weekly"}).status_code == 200
    with db_factory() as db:
        assert db.query(AuditLog).filter_by(action="report_generated").count() >= 2
