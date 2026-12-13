# Alert endpoints: filtered list, detail with evidence and related alerts, status/assignee/severity updates, and analyst notes.
import uuid
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.api.deps import ALL_ROLES, TRIAGE, require_roles
from app.api.v1.events import ev_out
from app.core.database import get_db
from app.models import Alert, AlertEvent, Event, Incident, IncidentAlert, InvestigationNote, User
from app.services import audit
from app.services.correlation.linking import NOTE, related_alerts
from app.utils.time import aware, utcnow

router = APIRouter(prefix="/alerts", tags=["alerts"])
STATUSES = ("new", "acknowledged", "investigating", "resolved", "false_positive")


class AlertPatch(BaseModel):
    status: str | None = Field(default=None, pattern="^(new|acknowledged|investigating|resolved|false_positive)$")
    severity: str | None = Field(default=None, pattern="^(informational|low|medium|high|critical)$")
    assignee_id: uuid.UUID | None = None


class NoteIn(BaseModel):
    note: str = Field(min_length=1, max_length=5000)


def alert_out(a: Alert, db: Session, names: dict | None = None) -> dict:
    who = None
    if a.assignee_id:
        who = (names or {}).get(a.assignee_id) or (db.get(User, a.assignee_id).username if db.get(User, a.assignee_id) else None)
    return {"id": str(a.id), "rule_key": a.rule_key, "rule_version": a.rule_version, "title": a.title, "severity": a.severity,
            "status": a.status, "group_values": a.group_values, "first_seen": aware(a.first_seen).isoformat(),
            "last_seen": aware(a.last_seen).isoformat(), "event_count": a.event_count, "assignee_id": str(a.assignee_id) if a.assignee_id else None,
            "assignee": who, "description": a.description}


@router.get("")
def list_alerts(status: str | None = None, severity: str | None = None, rule_key: str | None = Query(None, max_length=16),
                assignee_id: uuid.UUID | None = None, since: datetime | None = None, until: datetime | None = None,
                limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    stmt = select(Alert)
    for col, v in ((Alert.status, status), (Alert.severity, severity), (Alert.rule_key, rule_key), (Alert.assignee_id, assignee_id)):
        if v:
            stmt = stmt.where(col == v)
    if since:
        stmt = stmt.where(Alert.last_seen >= aware(since))
    if until:
        stmt = stmt.where(Alert.first_seen <= aware(until))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    names = {u.id: u.username for u in db.scalars(select(User))}
    rows = db.scalars(stmt.order_by(Alert.last_seen.desc()).limit(limit).offset(offset))
    return {"total": total, "limit": limit, "offset": offset, "items": [alert_out(a, db, names) for a in rows]}


@router.get("/{alert_id}")
def get_alert(alert_id: uuid.UUID, _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    a = db.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    evs = db.scalars(select(Event).join(AlertEvent, AlertEvent.event_id == Event.id)
                     .where(AlertEvent.alert_id == a.id).order_by(Event.timestamp).limit(500))
    notes = db.execute(select(InvestigationNote, User.username).join(User, User.id == InvestigationNote.author_id)
                       .where(InvestigationNote.alert_id == a.id).order_by(InvestigationNote.created_at)).all()
    incs = db.scalars(select(Incident).join(IncidentAlert, IncidentAlert.incident_id == Incident.id).where(IncidentAlert.alert_id == a.id))
    from app.services.enrichment.service import cached_for
    gv = a.group_values or {}
    enrichment = cached_for(db, [gv.get("source_ip"), gv.get("indicator"), gv.get("destination_ip")])
    return {**alert_out(a, db), "context": a.context, "enrichment": enrichment, "evidence": [ev_out(e, raw=True) for e in evs],
            "evidence_truncated": a.event_count > 500,
            "related_alerts": [alert_out(r, db) for r in related_alerts(db, a)], "correlation_note": NOTE,
            "notes": [{"id": str(n.id), "author": u, "note": n.note, "created_at": aware(n.created_at).isoformat()} for n, u in notes],
            "incidents": [{"id": str(i.id), "title": i.title, "status": i.status} for i in incs]}


@router.patch("/{alert_id}")
def patch_alert(alert_id: uuid.UUID, body: AlertPatch, actor: User = Depends(require_roles(*TRIAGE)), db: Session = Depends(get_db)):
    a = db.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    ch, sent = {}, body.model_dump(exclude_unset=True)
    if sent.get("assignee_id") and not db.get(User, sent["assignee_id"]):
        raise HTTPException(422, "Assignee does not exist")
    for k, v in sent.items():
        if getattr(a, k) != v:
            ch[k] = {"from": str(getattr(a, k)) if getattr(a, k) else None, "to": str(v) if v else None}
            setattr(a, k, v)
    a.updated_at = utcnow()
    db.commit()
    if ch:
        audit.record(db, "alert_updated", actor.id, "alert", a.id, changes=ch)
    return alert_out(a, db)


@router.post("/{alert_id}/notes", status_code=201)
def add_note(alert_id: uuid.UUID, body: NoteIn, actor: User = Depends(require_roles(*TRIAGE)), db: Session = Depends(get_db)):
    if not db.get(Alert, alert_id):
        raise HTTPException(404, "Alert not found")
    n = InvestigationNote(alert_id=alert_id, author_id=actor.id, note=body.note)
    db.add(n)
    db.commit()
    audit.record(db, "alert_note_added", actor.id, "alert", alert_id)
    return {"id": str(n.id), "author": actor.username, "note": n.note, "created_at": aware(n.created_at).isoformat()}
