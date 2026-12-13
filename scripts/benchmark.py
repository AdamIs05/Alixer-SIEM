#!/usr/bin/env python3
"""Reproducible performance measurement.
  ALIXER_DATABASE_URL=postgresql+psycopg://... ALIXER_SECRET_KEY=... python scripts/benchmark.py [N_EVENTS]
Creates a fresh schema in the target database (DROPS existing tables) -- use a scratch database."""
import os, random, statistics, sys, time, platform
from datetime import datetime, timedelta, timezone
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
os.environ.setdefault("ALIXER_ADMIN_PASSWORD", "BenchPassw0rd!2345")
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from app.core.database import Base, get_engine
import app.models  # noqa
from app.main import create_app
from app.models import Alert, Event, LogSource
from app.services.bootstrap import seed
from app.services.ingestion.jobs import create_job, process_pending

N = int(sys.argv[1]) if len(sys.argv) > 1 else 10000
random.seed(7)
eng = get_engine()
Base.metadata.drop_all(eng)
Base.metadata.create_all(eng)
base = datetime(2026, 12, 9, 0, 0, tzinfo=timezone.utc)
lines = []
for i in range(N):
    t = base + timedelta(seconds=int(i * 86400 / N))
    host = f"server{random.randint(1, 10):02d}"
    ts = t.strftime("%b %d %H:%M:%S")
    burst = next((k for k in range(1000, N, 2000) if k <= i < k + 15), None)  # 5 brute-force bursts of 15 failures
    if burst is not None:
        lines.append(f"{ts} server01 sshd[{i}]: Failed password for root from 198.51.100.{burst // 1000} port {20000 + i} ssh2")
    elif i % 50 < 3:  # ~6% failed logins, in bursts from a handful of IPs (generates real alerts)
        ip = f"203.0.113.{random.randint(1, 8)}"
        lines.append(f"{ts} {host} sshd[{i}]: Failed password for root from {ip} port {10000 + i % 50000} ssh2")
    else:
        lines.append(f"{ts} {host} sshd[{i}]: Accepted publickey for user{random.randint(1, 40)} from 10.0.{random.randint(0, 9)}.{random.randint(1, 250)} port {10000 + i % 50000} ssh2")
with Session(eng) as db:
    seed(db)
    src = LogSource(name="bench", source_type="linux", method="upload", parser="linux_auth", hostname="server01", simulated=True)
    db.add(src); db.commit()
    job = create_job(db, src, "file", "\n".join(lines), filename="bench.log")
    t0 = time.perf_counter()
    process_pending(db)
    dt = time.perf_counter() - t0
    db.refresh(job)
    n_alerts = db.query(Alert).count()
print(f"hardware: {os.cpu_count()} vCPU, {platform.platform()}, db={eng.dialect.name}")
print(f"ingest+parse+store+detect: {job.accepted_count} events in {dt:.2f}s = {job.accepted_count / dt:.0f} events/s (status {job.status}, {n_alerts} alerts)")

c = TestClient(create_app())
c.post("/api/v1/auth/login", json={"username": "admin", "password": os.environ["ALIXER_ADMIN_PASSWORD"]})
rng = {"range": "custom", "since": "2026-12-09T00:00:00Z", "until": "2026-12-10T00:00:00Z"}

def timeit(name, fn, reps=15):
    ts = []
    for _ in range(reps):
        t = time.perf_counter(); r = fn(); ts.append(time.perf_counter() - t); assert r.status_code == 200, r.text
    ts.sort()
    print(f"{name}: median {statistics.median(ts) * 1000:.0f} ms, p95 {ts[int(len(ts) * .95) - 1] * 1000:.0f} ms")

timeit("dashboard summary (24h range)", lambda: c.get("/api/v1/dashboard/summary", params=rng))
timeit("event search (filtered, page 50)", lambda: c.get("/api/v1/events", params={"source_ip": "203.0.113.3", "since": rng["since"], "until": rng["until"]}))
timeit("event search (unfiltered, page 50)", lambda: c.get("/api/v1/events", params={"since": rng["since"], "until": rng["until"]}))
timeit("alert list", lambda: c.get("/api/v1/alerts"))
timeit("summary report (json)", lambda: c.get("/api/v1/reports", params={"type": "summary", "since": rng["since"], "until": rng["until"]}), reps=5)
