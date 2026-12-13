# Password hashing (Argon2id), session token creation and validation, and the password policy.
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from app.core.config import get_settings

_ph = PasswordHasher()  # Argon2id defaults
DUMMY_HASH = _ph.hash("alixer-dummy-password")  # equalizes timing for unknown users


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(hashed: str, pw: str) -> bool:
    try:
        return _ph.verify(hashed, pw)
    except (VerificationError, InvalidHashError):
        return False


def pw_version(password_hash: str) -> str:
    """Changes whenever the password changes, so old sessions stop working."""
    return hashlib.sha256(password_hash.encode()).hexdigest()[:16]


def create_session_token(user_id: str, pv: str) -> tuple[str, str, datetime]:
    s = get_settings()
    csrf = secrets.token_urlsafe(32)
    exp = datetime.now(timezone.utc) + timedelta(minutes=s.session_minutes)
    token = jwt.encode({"sub": user_id, "csrf": csrf, "exp": exp, "jti": secrets.token_hex(16), "pv": pv},
                       s.secret_key, algorithm="HS256")
    return token, csrf, exp


def check_password_policy(pw: str, username: str = "") -> str | None:
    if len(pw) < 12:
        return "Password must be at least 12 characters"
    if len(pw) > 256:
        return "Password too long"
    if username and username.lower() in pw.lower():
        return "Password must not contain the username"
    if len(set(pw)) < 5:
        return "Password is too repetitive"
    return None


def decode_session_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, get_settings().secret_key, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
