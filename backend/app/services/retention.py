"""Retention policy. Events linked to an alert are kept as evidence until their alert is gone; raw logs are
redacted (not the normalized event) after the shorter raw-log window."""
from datetime import timedelta
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models import AlertEvent, AuditLog, Event, IngestionError, RevokedToken
from app.utils.time import utcnow

PLACEHOLDER = "[raw log purged by retention policy]"


def run(db: Session, dry_run: bool = False) -> dict:
    s, now = get_settings(), utcnow()
    ev_cut, raw_cut = now - timedelta(days=s.retention_events_days), now - timedelta(days=s.retention_raw_log_days)
    err_cut, aud_cut = now - timedelta(days=s.retention_errors_days), now - timedelta(days=s.retention_audit_days)
    linked = select(AlertEvent.event_id)
    q = {
        "raw_logs_redacted": (Event, [Event.timestamp < raw_cut, Event.raw_log != PLACEHOLDER, Event.id.not_in(linked)]),
        "events_deleted": (Event, [Event.timestamp < ev_cut, Event.id.not_in(linked)]),
        "ingestion_errors_deleted": (IngestionError, [IngestionError.created_at < err_cut]),
        "audit_records_deleted": (AuditLog, [AuditLog.timestamp < aud_cut]),
        "expired_revocations_deleted": (RevokedToken, [RevokedToken.expires_at < now]),
    }
    out = {}
    for name, (model, conds) in q.items():
        n = db.scalar(select(func.count()).select_from(model).where(*conds))
        out[name] = n
        if dry_run or not n:
            continue
        if name == "raw_logs_redacted":
            db.execute(update(Event).where(*conds).values(raw_log=PLACEHOLDER))
        else:
            db.execute(delete(model).where(*conds))
        db.commit()
    return out
