# Administrator endpoints: read-only effective settings, retention run (dry run or apply), and the audit log viewer.
import uuid
from datetime import datetime
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.api.deps import ADMIN, require_roles
from app.core.config import get_settings
from app.core.database import get_db
from app.models import AuditLog, User
from app.services import audit, retention
from app.services.health import service_health
from app.utils.time import aware

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/settings")
def settings(_: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    """Read-only effective configuration (no secrets). Change values through environment variables."""
    s = get_settings()
    return {"retention_days": {"events": s.retention_events_days, "raw_logs": s.retention_raw_log_days,
                               "ingestion_errors": s.retention_errors_days, "audit": s.retention_audit_days},
            "session_minutes": s.session_minutes, "cookie_secure": s.cookie_secure, "cors_origins": s.cors_origins,
            "login": {"max_failed_per_account": s.max_failed_logins, "lockout_minutes": s.lockout_minutes, "per_ip_per_min": s.login_ip_limit_per_min},
            "threat_intel": {"cache_ttl_hours": s.ti_cache_ttl_hours, "abuseipdb_threshold": s.ti_abuseipdb_threshold, "virustotal_threshold": s.ti_virustotal_threshold},
            "limits": {"upload_mb": 10, "ingest_batch": 1000, "export_rows": 10000, "query_range_days": 31},
            "health": service_health(db)}


@router.post("/retention/run")
def run_retention(dry_run: bool = True, actor: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    res = retention.run(db, dry_run=dry_run)
    if not dry_run:
        audit.record(db, "retention_run", actor.id, "retention", None, **res)
    return {"dry_run": dry_run, "result": res}


@router.get("/audit")
def audit_log(action: str | None = Query(None, max_length=64), actor_id: uuid.UUID | None = None, since: datetime | None = None,
              until: datetime | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
              _: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if actor_id:
        stmt = stmt.where(AuditLog.actor_id == actor_id)
    if since:
        stmt = stmt.where(AuditLog.timestamp >= aware(since))
    if until:
        stmt = stmt.where(AuditLog.timestamp <= aware(until))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    names = {u.id: u.username for u in db.scalars(select(User))}
    rows = db.scalars(stmt.order_by(AuditLog.timestamp.desc()).limit(limit).offset(offset))
    return {"total": total, "items": [{"id": str(a.id), "timestamp": aware(a.timestamp).isoformat(), "actor": names.get(a.actor_id),
                                       "action": a.action, "object_type": a.object_type, "object_id": a.object_id, "metadata": a.meta} for a in rows]}
