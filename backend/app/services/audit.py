# Writes audit log records and strips secret-looking keys before saving.
from sqlalchemy.orm import Session
from app.models import AuditLog

_SECRET_KEYS = {"password", "token", "api_key", "secret"}


def record(db: Session, action: str, actor_id=None, object_type=None, object_id=None, **meta) -> None:
    meta = {k: v for k, v in meta.items() if k.lower() not in _SECRET_KEYS}  # never log secrets
    db.add(AuditLog(actor_id=actor_id, action=action, object_type=object_type,
                    object_id=str(object_id) if object_id else None, meta=meta))
    db.commit()
