# User management endpoints: list, create, change role or status, and issue one-time password reset tokens.
import hashlib
import secrets
import uuid
from datetime import timedelta
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.api.deps import require_roles
from app.api.v1.auth import user_out
from app.core.database import get_db
from app.core.security import check_password_policy, hash_password
from app.models import PasswordResetToken, Role, User
from app.schemas import UserCreate, UserOut, UserUpdate
from app.services import audit

router = APIRouter(prefix="/users", tags=["users"])


def _role(db: Session, name: str) -> Role:
    return db.scalar(select(Role).where(Role.name == name))


@router.get("", response_model=list[UserOut])
def list_users(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
               _: User = Depends(require_roles("administrator", "soc_manager")),
               db: Session = Depends(get_db)):
    rows = db.scalars(select(User).order_by(User.created_at).limit(limit).offset(offset)).all()
    return [user_out(u) for u in rows]


@router.post("", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, actor: User = Depends(require_roles("administrator")),
                db: Session = Depends(get_db)):
    if (e := check_password_policy(body.password, body.username)):
        raise HTTPException(422, e)
    u = User(username=body.username, email=body.email, password_hash=hash_password(body.password),
             role_id=_role(db, body.role).id)
    db.add(u)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Username or email already exists")
    audit.record(db, "user_created", actor.id, "user", u.id, role=body.role)
    return user_out(u)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, body: UserUpdate,
                actor: User = Depends(require_roles("administrator")), db: Session = Depends(get_db)):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    if u.id == actor.id and (body.status == "disabled" or (body.role and body.role != "administrator")):
        raise HTTPException(400, "Administrators cannot demote or disable themselves")
    changes = {}
    if body.role and body.role != u.role.name:
        changes["role"] = {"from": u.role.name, "to": body.role}
        u.role_id = _role(db, body.role).id
    if body.status and body.status != u.status:
        changes["status"] = {"from": u.status, "to": body.status}
        u.status = body.status
    db.commit()
    db.refresh(u)
    if changes:
        audit.record(db, "user_updated", actor.id, "user", u.id, changes=changes)
    return user_out(u)


@router.post("/{user_id}/reset-token", status_code=201)
def issue_reset_token(user_id: uuid.UUID, actor: User = Depends(require_roles("administrator")), db: Session = Depends(get_db)):
    """No email infrastructure in v1.0: an admin issues a one-time token (30 min) and hands it to the user out-of-band."""
    from app.utils.time import utcnow
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    for old in db.scalars(select(PasswordResetToken).where(PasswordResetToken.user_id == u.id, PasswordResetToken.used_at.is_(None))):
        old.used_at = utcnow()
    raw = secrets.token_urlsafe(32)
    db.add(PasswordResetToken(user_id=u.id, token_hash=hashlib.sha256(raw.encode()).hexdigest(), created_by=actor.id,
                              expires_at=utcnow() + timedelta(minutes=30)))
    db.commit()
    audit.record(db, "password_reset_issued", actor.id, "user", u.id)
    return {"token": raw, "expires_in_minutes": 30, "note": "Shown once. Give it to the user; they redeem it at POST /auth/password-reset/confirm."}
