# Event explorer endpoints: filtered and paginated search, event detail with raw log, and CSV/JSON export with formula-injection protection.
import csv
import io
import json
import uuid
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.api.deps import ALL_ROLES, TRIAGE, require_roles
from app.core.database import get_db
from app.models import Alert, AlertEvent, Event, User
from app.services import audit
from app.utils.time import aware, utcnow

router = APIRouter(prefix="/events", tags=["events"])
MAX_RANGE = timedelta(days=31)
EXPORT_MAX = 10000


def ev_out(e: Event, raw: bool = False) -> dict:
    d = {"id": str(e.id), "timestamp": aware(e.timestamp).isoformat(), "received_at": aware(e.received_at).isoformat(),
         "source_id": str(e.source_id), "source_type": e.source_type, "hostname": e.hostname, "source_ip": e.source_ip,
         "destination_ip": e.destination_ip, "username": e.username, "category": e.category, "event_type": e.event_type,
         "severity": e.severity, "application": e.application, "message": e.message}
    if raw:
        d.update(raw_log=e.raw_log, metadata=e.meta, process_name=e.process_name, parser_name=e.parser_name,
                 parser_version=e.parser_version, parse_status=e.parse_status)
    return d


def build_query(source_ip, destination_ip, username, hostname, event_type, category, severity, source_id, q, since, until):
    until = until or utcnow()
    since = since or until - timedelta(hours=24)
    since, until = aware(since), aware(until)
    if until - since > MAX_RANGE:
        raise HTTPException(422, "Time range may not exceed 31 days")
    stmt = select(Event).where(Event.timestamp >= since, Event.timestamp <= until)
    for col, val in ((Event.source_ip, source_ip), (Event.destination_ip, destination_ip), (Event.username, username),
                     (Event.hostname, hostname), (Event.event_type, event_type), (Event.category, category),
                     (Event.severity, severity), (Event.source_id, source_id)):
        if val:
            stmt = stmt.where(col == val)
    if q:
        esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        stmt = stmt.where(Event.message.ilike(f"%{esc}%", escape="\\"))
    return stmt


FILTERS = dict(source_ip=Query(None, max_length=64), destination_ip=Query(None, max_length=64), username=Query(None, max_length=255),
               hostname=Query(None, max_length=255), event_type=Query(None, max_length=64), category=Query(None, max_length=32),
               severity=Query(None, max_length=16), source_id=Query(None), q=Query(None, max_length=200),
               since=Query(None), until=Query(None))


@router.get("")
def list_events(source_ip: str | None = FILTERS["source_ip"], destination_ip: str | None = FILTERS["destination_ip"],
                username: str | None = FILTERS["username"], hostname: str | None = FILTERS["hostname"],
                event_type: str | None = FILTERS["event_type"], category: str | None = FILTERS["category"],
                severity: str | None = FILTERS["severity"], source_id: uuid.UUID | None = FILTERS["source_id"],
                q: str | None = FILTERS["q"], since: datetime | None = FILTERS["since"], until: datetime | None = FILTERS["until"],
                limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=100000),
                _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    stmt = build_query(source_ip, destination_ip, username, hostname, event_type, category, severity, source_id, q, since, until)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(Event.timestamp.desc()).limit(limit).offset(offset))
    return {"total": total, "limit": limit, "offset": offset, "items": [ev_out(e) for e in rows]}


def _safe_cell(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s  # CSV formula-injection guard


@router.get("/export")
def export_events(format: str = Query("csv", pattern="^(csv|json)$"), limit: int = Query(1000, ge=1, le=EXPORT_MAX),
                  source_ip: str | None = FILTERS["source_ip"], destination_ip: str | None = FILTERS["destination_ip"],
                  username: str | None = FILTERS["username"], hostname: str | None = FILTERS["hostname"],
                  event_type: str | None = FILTERS["event_type"], category: str | None = FILTERS["category"],
                  severity: str | None = FILTERS["severity"], source_id: uuid.UUID | None = FILTERS["source_id"],
                  q: str | None = FILTERS["q"], since: datetime | None = FILTERS["since"], until: datetime | None = FILTERS["until"],
                  user: User = Depends(require_roles(*TRIAGE)), db: Session = Depends(get_db)):
    stmt = build_query(source_ip, destination_ip, username, hostname, event_type, category, severity, source_id, q, since, until)
    rows = [ev_out(e, raw=True) for e in db.scalars(stmt.order_by(Event.timestamp.desc()).limit(limit))]
    audit.record(db, "events_exported", user.id, "events", None, format=format, rows=len(rows))
    if format == "json":
        return Response(json.dumps(rows, default=str), media_type="application/json",
                        headers={"Content-Disposition": "attachment; filename=events.json"})
    buf = io.StringIO()
    cols = ["id", "timestamp", "hostname", "source_ip", "destination_ip", "username", "category", "event_type", "severity", "message", "raw_log"]
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        w.writerow([_safe_cell(r.get(c)) for c in cols])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=events.csv"})


@router.get("/{event_id}")
def get_event(event_id: uuid.UUID, _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    e = db.get(Event, event_id)
    if not e:
        raise HTTPException(404, "Event not found")
    alerts = db.scalars(select(Alert).join(AlertEvent, AlertEvent.alert_id == Alert.id).where(AlertEvent.event_id == e.id))
    return {**ev_out(e, raw=True), "alerts": [{"id": str(a.id), "title": a.title, "severity": a.severity, "rule_key": a.rule_key} for a in alerts]}
