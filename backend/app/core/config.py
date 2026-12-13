# Application settings read from environment variables (prefix ALIXER_). The secret key and database URL are required.
from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ALIXER_", env_file=".env", extra="ignore")

    database_url: str
    secret_key: str = Field(min_length=32)  # required; never hardcoded
    session_minutes: int = 60
    cookie_secure: bool = False  # set True behind TLS
    cors_origins: list[str] = ["http://localhost:5173"]
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    admin_username: str = "admin"
    admin_email: str = "admin@alixer.example"
    admin_password: str | None = None  # bootstrap only if no users exist
    ti_cache_ttl_hours: int = 24
    ti_failure_ttl_minutes: int = 5
    ti_abuseipdb_threshold: int = 75  # abuseConfidenceScore >= this => flagged
    ti_virustotal_threshold: int = 3  # malicious engine verdicts >= this => flagged
    retention_events_days: int = 90
    retention_raw_log_days: int = 30
    retention_errors_days: int = 30
    retention_audit_days: int = 365
    login_ip_limit_per_min: int = 30


@lru_cache
def get_settings() -> Settings:
    return Settings()
