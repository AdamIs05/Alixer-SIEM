# Dashboard summary: counts, time series, top sources and hosts, recent alerts, source status and system health for a chosen time range.
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.api.deps import ALL_ROLES, require_roles
from app.core.database import get_db
from app.models import Alert, Event, Incident, LogSource, User
from app.services.health import service_health
from app.utils.time import aware, utcnow

router = APIRouter(prefix="/dashboard", tags=["dashboard"])
RANGES = {"15m": 15, "1h": 60, "24h": 1440, "7d": 10080}
FMT = {"minute": "%Y-%m-%dT%H:%M:00Z", "hour": "%Y-%m-%dT%H:00:00Z", "day": "%Y-%m-%dT00:00:00Z"}


def bucket(db: Session, col, interval: str):
    if db.get_bind().dialect.name == "postgresql":
        return func.to_char(func.timezone("UTC", func.date_trunc(interval, col)), 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    return func.strftime(FMT[interval], col)


@router.get("/summary")
def summary(range: str = Query("24h", pattern="^(15m|1h|24h|7d|custom)$"), since: datetime | None = None, until: datetime | None = None,
            interval: str | None = Query(None, pattern="^(minute|hour|day)$"),
            _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    if range == "custom":
        if not since or not until or until <= since or aware(until) - aware(since) > timedelta(days=92):
            raise HTTPException(422, "Custom range needs since < until, at most 92 days")
        since, until = aware(since), aware(until)
    else:
        until = utcnow()
        since = until - timedelta(minutes=RANGES[range])
    span = until - since
    interval = interval or ("minute" if span <= timedelta(hours=2) else "hour" if span <= timedelta(days=3) else "day")
    ev_rng = (Event.timestamp >= since, Event.timestamp <= until)
    al_rng = (Alert.first_seen >= since, Alert.first_seen <= until)

    total_events = db.scalar(select(func.count()).select_from(Event).where(*ev_rng))
    by_sev = dict(db.execute(select(Alert.severity, func.count()).where(*al_rng).group_by(Alert.severity)).all())
    tl = db.execute(select(bucket(db, Event.timestamp, interval).label("b"), func.count()).where(*ev_rng).group_by("b").order_by("b")).all()
    top_ips = db.execute(select(Event.source_ip, func.count().label("c")).where(*ev_rng, Event.source_ip.is_not(None))
                         .group_by(Event.source_ip).order_by(func.count().desc()).limit(10)).all()
    top_hosts = db.execute(select(Event.hostname, func.count().label("c")).where(*ev_rng, Event.hostname.is_not(None))
                           .group_by(Event.hostname).order_by(func.count().desc()).limit(10)).all()
    recent = db.scalars(select(Alert).where(*al_rng).order_by(Alert.last_seen.desc()).limit(8))
    sources = db.scalars(select(LogSource).order_by(LogSource.name)).all()
    sim = db.scalar(select(func.count()).select_from(Event).join(LogSource, LogSource.id == Event.source_id)
                    .where(*ev_rng, LogSource.simulated.is_(True))) or 0
    return {
        "range": {"since": aware(since).isoformat(), "until": aware(until).isoformat(), "interval": interval, "timezone": "UTC"},
        "contains_simulated_data": sim > 0, "simulated_event_count": sim,
        "kpis": {"total_events": total_events, "alerts": sum(by_sev.values()),
                 "critical_alerts": by_sev.get("critical", 0), "high_alerts": by_sev.get("high", 0),
                 "active_incidents": db.scalar(select(func.count()).select_from(Incident).where(Incident.status.notin_(("resolved", "closed")))),
                 "monitored_sources": len(sources)},
        "events_over_time": [{"bucket": b, "count": c} for b, c in tl],
        "alerts_by_severity": [{"severity": s, "count": by_sev.get(s, 0)} for s in ("critical", "high", "medium", "low", "informational")],
        "top_source_ips": {"metric": "events with this source IP in range", "items": [{"ip": i, "count": c} for i, c in top_ips]},
        "top_targeted_hosts": {"metric": "events reported by this hostname in range", "items": [{"hostname": h, "count": c} for h, c in top_hosts]},
        "recent_alerts": [{"id": str(a.id), "title": a.title, "severity": a.severity, "status": a.status, "rule_key": a.rule_key,
                           "first_seen": aware(a.first_seen).isoformat(), "hostname": (a.group_values or {}).get("hostname")} for a in recent],
        "sources": [{"id": str(s.id), "name": s.name, "status": s.status, "simulated": s.simulated,
                     "last_event_at": aware(s.last_event_at).isoformat() if s.last_event_at else None} for s in sources],
        "health": service_health(db),
    }
