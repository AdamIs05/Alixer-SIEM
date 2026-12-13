# Authentication endpoints: login with lockout and per-IP throttle, logout with session revocation, session restore, password change and reset redemption.
import hashlib
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.deps import COOKIE, current_user
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (DUMMY_HASH, check_password_policy, create_session_token, decode_session_token, hash_password,
                               pw_version, verify_password)
from app.models import PasswordResetToken, RevokedToken, User
from pydantic import BaseModel, Field
from app.schemas import LoginIn, LoginOut, UserOut
from app.services import audit

router = APIRouter(prefix="/auth", tags=["auth"])
_login_hits: dict = defaultdict(deque)  # per-process; use a shared store for multi-replica deployments


def user_out(u: User) -> UserOut:
    return UserOut(id=u.id, username=u.username, email=u.email, role=u.role.name, status=u.status)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@router.post("/login", response_model=LoginOut)
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    s = get_settings()
    now = datetime.now(timezone.utc)
    ip, q, t = (request.client.host if request.client else "?"), None, time.monotonic()
    q = _login_hits[ip]  # per-source-IP throttle on top of per-account lockout (stops username spraying)
    while q and t - q[0] > 60:
        q.popleft()
    if len(q) >= s.login_ip_limit_per_min:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many login attempts. Try again later.", headers={"Retry-After": "60"})
    q.append(t)
    user = db.scalar(select(User).where(User.username == body.username))
    if user and user.locked_until and _aware(user.locked_until) > now:
        audit.record(db, "login_blocked_locked", actor_id=user.id)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many failed attempts. Try again later.")
    ok = verify_password(user.password_hash if user else DUMMY_HASH, body.password)
    if not (user and ok and user.status == "active"):
        if user:
            user.failed_attempts += 1
            if user.failed_attempts >= s.max_failed_logins:
                user.locked_until = now + timedelta(minutes=s.lockout_minutes)
                user.failed_attempts = 0
            db.commit()
        audit.record(db, "login_failure", actor_id=user.id if user else None, username=body.username[:64])
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")  # generic on purpose
    user.failed_attempts, user.locked_until = 0, None
    db.commit()
    token, csrf, exp = create_session_token(str(user.id), pw_version(user.password_hash))
    response.set_cookie(COOKIE, token, httponly=True, secure=s.cookie_secure, samesite="strict",
                        max_age=s.session_minutes * 60, path="/")
    audit.record(db, "login_success", actor_id=user.id)
    return LoginOut(user=user_out(user), csrf_token=csrf)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, user: User = Depends(current_user), db: Session = Depends(get_db)):
    c = request.state.claims  # server-side revocation: a stolen cookie is useless after logout
    db.add(RevokedToken(jti=c["jti"], expires_at=datetime.fromtimestamp(c["exp"], timezone.utc)))
    db.commit()
    response.delete_cookie(COOKIE, path="/")
    audit.record(db, "logout", actor_id=user.id)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(current_user)):
    return user_out(user)


@router.get("/session", response_model=LoginOut)
def session(request: Request, user: User = Depends(current_user)):
    """Lets the SPA restore its CSRF token after a page reload (the session cookie itself is HttpOnly)."""
    claims = decode_session_token(request.cookies.get(COOKIE, ""))
    return LoginOut(user=user_out(user), csrf_token=claims["csrf"])


class ChangePw(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class ConfirmReset(BaseModel):
    token: str = Field(min_length=16, max_length=128)
    new_password: str = Field(max_length=256)


@router.post("/change-password", status_code=204)
def change_password(body: ChangePw, response: Response, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not verify_password(user.password_hash, body.current_password):
        audit.record(db, "password_change_failed", user.id)
        raise HTTPException(400, "Current password is incorrect")
    if (e := check_password_policy(body.new_password, user.username)):
        raise HTTPException(422, e)
    user.password_hash = hash_password(body.new_password)
    db.commit()
    response.delete_cookie(COOKIE, path="/")  # old sessions are invalidated by the password-version claim
    audit.record(db, "password_changed", user.id, "user", user.id)


@router.post("/password-reset/confirm", status_code=204)
def confirm_reset(body: ConfirmReset, db: Session = Depends(get_db)):
    """Redeem a one-time token issued by an administrator (POST /users/{id}/reset-token)."""
    th = hashlib.sha256(body.token.encode()).hexdigest()
    row = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == th))
    now = datetime.now(timezone.utc)
    if not row or row.used_at or _aware(row.expires_at) < now:
        raise HTTPException(400, "Invalid or expired reset token")
    user = db.get(User, row.user_id)
    if (e := check_password_policy(body.new_password, user.username)):
        raise HTTPException(422, e)
    user.password_hash, user.failed_attempts, user.locked_until, row.used_at = hash_password(body.new_password), 0, None, now
    db.commit()
    audit.record(db, "password_reset_completed", user.id, "user", user.id)
