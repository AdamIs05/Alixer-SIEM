#!/usr/bin/env python3
# this is made by Adam Iskandar @adamiiskandr
"""Snapshot a RUNNING Alixer (demo data loaded) into frontend/src/demo-data.json for the static demo build.
  API=http://127.0.0.1:8765/api/v1 ADMIN_PASSWORD=... python scripts/make_demo_fixture.py"""
import json, os, httpx
API, R = os.environ["API"], {"since": "2026-12-09T00:00:00Z", "until": "2026-12-10T00:00:00Z"}
c = httpx.Client(base_url=API, timeout=30)
csrf = c.post("/auth/login", json={"username": "admin", "password": os.environ["ADMIN_PASSWORD"]}).json()["csrf_token"]
H = {"X-CSRF-Token": csrf}
get = lambda p, **q: c.get(p, params=q).json()
c.post("/threat-intel/indicators", json={"indicator": "203.0.113.50", "note": "simulated lab indicator"}, headers=H)  # makes ALX-010 fire
al = get("/alerts", limit=200)
b3 = next(a for a in al["items"] if a["rule_key"] == "ALX-003")
inc = c.post("/incidents", json={"title": "SSH brute force on server01 (demo)", "description": "Simulated incident created from the ALX-003 alert.", "alert_ids": [b3["id"]]}, headers=H).json()
c.patch(f"/incidents/{inc['id']}", json={"status": "investigating"}, headers=H)
c.post(f"/incidents/{inc['id']}/notes", json={"note": "Source IP is external; checking whether the later login was legitimate."}, headers=H)
c.patch(f"/alerts/{b3['id']}", json={"status": "investigating"}, headers=H)
al = get("/alerts", limit=200)
ev = get("/events", limit=200, **R)
out = {
 "me": c.get("/auth/me").json(), "dash": get("/dashboard/summary", range="custom", **R),
 "alertList": al, "alerts": {a["id"]: get(f"/alerts/{a['id']}") for a in al["items"]},
 "events": {e["id"]: get(f"/events/{e['id']}") for e in ev["items"]},
 "incidentList": get("/incidents", limit=100), "rules": get("/rules"), "sources": get("/sources"), "parsers": get("/sources/parsers"),
 "jobs": get("/ingest/jobs", limit=100), "tiProviders": get("/threat-intel/providers"), "tiIndicators": get("/threat-intel/indicators"),
 "tiHistory": get("/threat-intel/history", limit=100), "users": get("/users", limit=200), "settings": get("/admin/settings"),
 "audit": get("/admin/audit", limit=200), "keys": get("/api-keys"), "reportTypes": get("/reports/types"),
}
out["incidents"] = {i["id"]: get(f"/incidents/{i['id']}") for i in out["incidentList"]["items"]}
out["reports"] = {t: get("/reports", type=t, **R) for t in ("summary", "top_threat_sources", "authentication", "critical_alerts", "source_health")}
out["reports"]["incident"] = get("/reports", type="incident", incident_id=inc["id"])
json.dump(out, open("frontend/src/demo-data.json", "w"), separators=(",", ":"))
print("events", len(out["events"]), "alerts", len(out["alerts"]), "incidents", len(out["incidents"]), "bytes", os.path.getsize("frontend/src/demo-data.json"))
