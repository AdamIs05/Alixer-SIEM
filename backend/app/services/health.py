# Service heartbeats and the combined health report.
from datetime import timedelta
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session
from app.models import Heartbeat, IngestionJob
from app.utils.time import aware, utcnow

FRESH = timedelta(seconds=30)


def beat(db: Session, name: str, detail: dict | None = None) -> None:
    hb = db.get(Heartbeat, name)
    if hb is None:
        hb = Heartbeat(name=name, detail={})
        db.add(hb)
    hb.last_seen, hb.detail = utcnow(), detail or {}
    db.commit()


def service_health(db: Session) -> dict:
    try:
        db.execute(text("SELECT 1"))
        database = "ok"
    except Exception:
        return {"status": "degraded", "components": {"api": "ok", "database": "error"}, "details": {}}
    comps, details = {"api": "ok", "database": database}, {}
    pending = db.scalar(select(func.count()).select_from(IngestionJob).where(IngestionJob.status.in_(("pending", "running"))))
    comps["queue"], details["queue"] = "ok", {"pending_jobs": pending, "backend": "postgresql job table"}
    for name, key in (("worker", "worker"), ("syslog", "syslog_listener")):
        hb = db.get(Heartbeat, name)
        if hb is None:
            comps[key] = "not_running"
        else:
            comps[key] = "ok" if utcnow() - aware(hb.last_seen) < FRESH else "stale"
            details[key] = {"last_seen": aware(hb.last_seen).isoformat(), **(hb.detail or {})}
    degraded = any(v in ("error", "stale", "not_running") for k, v in comps.items() if k in ("database", "worker"))
    return {"status": "degraded" if degraded else "ok", "components": comps, "details": details}
