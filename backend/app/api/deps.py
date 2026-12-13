# Shared request dependencies: session check with CSRF validation, role-based access helpers, and API-key authentication with per-key rate limiting.
import hmac
import uuid
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.security import decode_session_token, pw_version
from app.models import RevokedToken, User

COOKIE = "alixer_session"
SAFE = {"GET", "HEAD", "OPTIONS"}


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(COOKIE)
    claims = decode_session_token(token) if token else None
    if not claims:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    if request.method not in SAFE:  # CSRF: header must match claim in signed session
        sent = request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(sent, claims["csrf"]):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF validation failed")
    user = db.get(User, uuid.UUID(claims["sub"]))
    if (not user or user.status != "active" or claims.get("pv") != pw_version(user.password_hash)
            or db.get(RevokedToken, claims.get("jti", ""))):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    request.state.claims = claims
    return user


def require_roles(*roles: str):
    def dep(user: User = Depends(current_user)) -> User:
        if user.role.name not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient permissions")
        return user
    return dep


ALL_ROLES = ("administrator", "soc_manager", "soc_analyst", "viewer")
TRIAGE = ("administrator", "soc_manager", "soc_analyst")
ADMIN = ("administrator",)


import hashlib
import time
from collections import defaultdict, deque
from fastapi import Header
from app.models import ApiKey
from app.utils.time import aware, utcnow

_hits: dict = defaultdict(deque)  # per-process sliding window; documented limitation for multi-replica deployments


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def api_key_auth(x_api_key: str = Header(default="", alias="X-API-Key"), db: Session = Depends(get_db)) -> ApiKey:
    key = db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(x_api_key))) if x_api_key else None
    if not key or key.revoked_at or (key.expires_at and aware(key.expires_at) < utcnow()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or revoked API key")
    if "ingest" not in (key.scopes or []):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "API key lacks the 'ingest' scope")
    q, now = _hits[key.id], time.monotonic()
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= key.rate_limit_per_min:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Rate limit exceeded", headers={"Retry-After": "60"})
    q.append(now)
    key.last_used_at = utcnow()
    db.commit()
    return key
