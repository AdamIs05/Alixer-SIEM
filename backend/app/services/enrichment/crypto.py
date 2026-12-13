# Encrypts and decrypts stored provider API keys with a key derived from the application secret.
import base64
import hashlib
from cryptography.fernet import Fernet, InvalidToken
from app.core.config import get_settings


def _f() -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(get_settings().secret_key.encode()).digest()))


def encrypt(s: str) -> str:
    return _f().encrypt(s.encode()).decode()


def decrypt(s: str) -> str | None:
    try:
        return _f().decrypt(s.encode()).decode()
    except InvalidToken:  # SECRET_KEY rotated: treat as unconfigured rather than crash
        return None
