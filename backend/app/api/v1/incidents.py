# Incident endpoints: create from alerts, update status and assignee, link alerts, notes, and the combined timeline.
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.api.deps import ALL_ROLES, TRIAGE, require_roles
from app.api.v1.alerts import NoteIn, alert_out
from app.core.database import get_db
from app.models import Alert, AuditLog, Incident, IncidentAlert, InvestigationNote, User
from app.services import audit
from app.utils.time import aware, utcnow

router = APIRouter(prefix="/incidents", tags=["incidents"])
TERMINAL = ("resolved", "closed")
STATUS_RE = "^(open|investigating|contained|resolved|closed)$"
SEV_RE = "^(informational|low|medium|high|critical)$"
RANK = ["informational", "low", "medium", "high", "critical"]


class IncidentIn(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    description: str = Field(default="", max_length=10000)
    severity: str | None = Field(default=None, pattern=SEV_RE)
    alert_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)
    assignee_id: uuid.UUID | None = None


class IncidentPatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=10000)
    severity: str | None = Field(default=None, pattern=SEV_RE)
    status: str | None = Field(default=None, pattern=STATUS_RE)
    assignee_id: uuid.UUID | None = None
    resolution_notes: str | None = Field(default=None, max_length=10000)


class LinkIn(BaseModel):
    alert_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)


def inc_out(i: Incident, db: Session) -> dict:
    n = db.scalar(select(func.count()).select_from(IncidentAlert).where(IncidentAlert.incident_id == i.id))
    who = db.get(User, i.assignee_id).username if i.assignee_id and db.get(User, i.assignee_id) else None
    return {"id": str(i.id), "title": i.title, "description": i.description, "severity": i.severity, "status": i.status,
            "assignee_id": str(i.assignee_id) if i.assignee_id else None, "assignee": who, "affected_assets": i.affected_assets,
            "resolution_notes": i.resolution_notes, "opened_at": aware(i.opened_at).isoformat(),
            "closed_at": aware(i.closed_at).isoformat() if i.closed_at else None, "alert_count": n}


def _link(db: Session, inc: Incident, alert_ids, actor: User):
    have = set(db.scalars(select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == inc.id)))
    assets = set(inc.affected_assets or [])
    for aid in alert_ids:
        a = db.get(Alert, aid)
        if not a:
            raise HTTPException(404, f"Alert {aid} not found")
        if aid not in have:
            db.add(IncidentAlert(incident_id=inc.id, alert_id=aid))
            have.add(aid)
            audit.record(db, "incident_alert_linked", actor.id, "incident", inc.id, alert_id=str(aid))
        gv = a.group_values or {}
        assets.update(str(v) for k, v in gv.items() if k in ("hostname", "source_ip", "username") and v)
    inc.affected_assets = sorted(assets)
    db.commit()


@router.get("")
def list_incidents(status: str | None = Query(None, pattern=STATUS_RE), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                   _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    stmt = select(Incident)
    if status:
        stmt = stmt.where(Incident.status == status)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(Incident.opened_at.desc()).limit(limit).offset(offset))
    return {"total": total, "items": [inc_out(i, db) for i in rows]}


@router.post("", status_code=201)
def create_incident(body: IncidentIn, actor: User = Depends(require_roles(*TRIAGE)), db: Session = Depends(get_db)):
    alerts = [db.get(Alert, a) for a in body.alert_ids]
    if any(a is None for a in alerts):
        raise HTTPException(404, "One or more alerts not found")
    sev = body.severity or (max((a.severity for a in alerts), key=RANK.index) if alerts else "medium")
    if body.assignee_id and not db.get(User, body.assignee_id):
        raise HTTPException(422, "Assignee does not exist")
    inc = Incident(title=body.title, description=body.description, severity=sev, assignee_id=body.assignee_id, affected_assets=[])
    db.add(inc)
    db.commit()
    audit.record(db, "incident_created", actor.id, "incident", inc.id, title=inc.title)
    _link(db, inc, body.alert_ids, actor)
    return inc_out(inc, db)


@router.get("/{incident_id}")
def get_incident(incident_id: uuid.UUID, _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    i = db.get(Incident, incident_id)
    if not i:
        raise HTTPException(404, "Incident not found")
    links = db.execute(select(IncidentAlert, Alert).join(Alert, Alert.id == IncidentAlert.alert_id).where(IncidentAlert.incident_id == i.id)).all()
    notes = db.execute(select(InvestigationNote, User.username).join(User, User.id == InvestigationNote.author_id)
                       .where(InvestigationNote.incident_id == i.id)).all()
    audits = db.scalars(select(AuditLog).where(AuditLog.object_type == "incident", AuditLog.object_id == str(i.id),
                                               AuditLog.action.in_(("incident_created", "incident_updated"))))
    tl = [{"time": aware(l.linked_at).isoformat(), "type": "alert_linked", "text": f"Alert linked: {a.title} ({a.severity})"} for l, a in links]
    tl += [{"time": aware(n.created_at).isoformat(), "type": "note", "text": n.note, "author": u} for n, u in notes]
    for a in audits:
        ch = (a.meta or {}).get("changes")
        text = "Incident created" if a.action == "incident_created" else "Updated: " + "; ".join(
            f"{k} {v.get('from')} → {v.get('to')}" for k, v in (ch or {}).items() if k != "resolution_notes")
        tl.append({"time": aware(a.timestamp).isoformat(), "type": "status_change" if ch and "status" in ch else "update", "text": text})
    tl.sort(key=lambda x: x["time"])
    return {**inc_out(i, db), "alerts": [alert_out(a, db) for _, a in links], "timeline": tl}


@router.patch("/{incident_id}")
def patch_incident(incident_id: uuid.UUID, body: IncidentPatch, actor: User = Depends(require_roles(*TRIAGE)), db: Session = Depends(get_db)):
    i = db.get(Incident, incident_id)
    if not i:
        raise HTTPException(404, "Incident not found")
    sent, ch = body.model_dump(exclude_unset=True), {}
    if sent.get("assignee_id") and not db.get(User, sent["assignee_id"]):
        raise HTTPException(422, "Assignee does not exist")
    for k, v in sent.items():
        old = getattr(i, k)
        if old != v:
            ch[k] = {"from": str(old) if old is not None else None, "to": str(v) if v is not None else None}
            setattr(i, k, v)
    if "status" in ch:
        i.closed_at = utcnow() if i.status == "closed" else None
    db.commit()
    if ch:
        audit.record(db, "incident_updated", actor.id, "incident", i.id, changes=ch)
    return inc_out(i, db)


@router.post("/{incident_id}/alerts")
def link_alerts(incident_id: uuid.UUID, body: LinkIn, actor: User = Depends(require_roles(*TRIAGE)), db: Session = Depends(get_db)):
    i = db.get(Incident, incident_id)
    if not i:
        raise HTTPException(404, "Incident not found")
    _link(db, i, body.alert_ids, actor)
    return inc_out(i, db)


@router.post("/{incident_id}/notes", status_code=201)
def add_note(incident_id: uuid.UUID, body: NoteIn, actor: User = Depends(require_roles(*TRIAGE)), db: Session = Depends(get_db)):
    if not db.get(Incident, incident_id):
        raise HTTPException(404, "Incident not found")
    n = InvestigationNote(incident_id=incident_id, author_id=actor.id, note=body.note)
    db.add(n)
    db.commit()
    audit.record(db, "incident_note_added", actor.id, "incident", incident_id)
    return {"id": str(n.id), "author": actor.username, "note": n.note, "created_at": aware(n.created_at).isoformat()}
