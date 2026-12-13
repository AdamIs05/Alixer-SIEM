import uuid
from datetime import datetime, timezone
from sqlalchemy import (JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, Uuid)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid():
    return mapped_column(Uuid, primary_key=True, default=uuid.uuid4)


def _dt(**kw):
    return mapped_column(DateTime(timezone=True), **kw)


class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True)
    permissions: Mapped[list] = mapped_column(JSON, default=list)


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _uuid()
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"))
    status: Mapped[str] = mapped_column(String(16), default="active")
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = _dt(nullable=True)
    created_at: Mapped[datetime] = _dt(default=utcnow)
    role: Mapped[Role] = relationship(lazy="joined")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[uuid.UUID] = _uuid()
    actor_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    object_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    object_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    meta: Mapped[dict] = mapped_column("metadata", JSON, default=dict)
    timestamp: Mapped[datetime] = _dt(default=utcnow, index=True)


class LogSource(Base):
    __tablename__ = "log_sources"
    id: Mapped[uuid.UUID] = _uuid()
    name: Mapped[str] = mapped_column(String(128), unique=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    address: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    source_type: Mapped[str] = mapped_column(String(16))  # linux|windows|firewall|network|application|generic
    method: Mapped[str] = mapped_column(String(16))  # upload|rest|syslog
    parser: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="unverified")  # active|inactive|error|unverified
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    last_event_at: Mapped[datetime | None] = _dt(nullable=True)
    accepted_count: Mapped[int] = mapped_column(Integer, default=0)
    rejected_count: Mapped[int] = mapped_column(Integer, default=0)
    total_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = _dt(default=utcnow)


class IngestionJob(Base):
    __tablename__ = "ingestion_jobs"
    id: Mapped[uuid.UUID] = _uuid()
    source_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("log_sources.id"), index=True)
    method: Mapped[str] = mapped_column(String(16))
    parser: Mapped[str] = mapped_column(String(32))
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    content_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(24), default="pending", index=True)
    payload: Mapped[str | None] = mapped_column(Text, nullable=True)  # cleared after success
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    total_count: Mapped[int] = mapped_column(Integer, default=0)
    accepted_count: Mapped[int] = mapped_column(Integer, default=0)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0)
    error_count: Mapped[int] = mapped_column(Integer, default=0)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    created_at: Mapped[datetime] = _dt(default=utcnow)
    started_at: Mapped[datetime | None] = _dt(nullable=True)
    finished_at: Mapped[datetime | None] = _dt(nullable=True)


class IngestionError(Base):  # quarantine of malformed records
    __tablename__ = "ingestion_errors"
    id: Mapped[uuid.UUID] = _uuid()
    job_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("ingestion_jobs.id"), index=True)
    line_no: Mapped[int] = mapped_column(Integer)
    error: Mapped[str] = mapped_column(String(500))
    raw: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = _dt(default=utcnow)


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (UniqueConstraint("source_id", "dedup_hash", name="uq_event_dedup"),
                      Index("ix_events_source_ts", "source_id", "timestamp"))
    id: Mapped[uuid.UUID] = _uuid()
    timestamp: Mapped[datetime] = _dt(index=True)
    received_at: Mapped[datetime] = _dt()
    source_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("log_sources.id"), index=True)
    source_type: Mapped[str] = mapped_column(String(16))
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    username: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    category: Mapped[str] = mapped_column(String(32), index=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    application: Mapped[str | None] = mapped_column(String(128), nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    message: Mapped[str] = mapped_column(Text)
    raw_log: Mapped[str] = mapped_column(Text)
    meta: Mapped[dict] = mapped_column("metadata", JSON, default=dict)
    parser_name: Mapped[str] = mapped_column(String(32))
    parser_version: Mapped[str] = mapped_column(String(16))
    parse_status: Mapped[str] = mapped_column(String(16), default="success")
    dedup_hash: Mapped[str] = mapped_column(String(64))


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[uuid.UUID] = _uuid()
    name: Mapped[str] = mapped_column(String(128))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    prefix: Mapped[str] = mapped_column(String(12))
    scopes: Mapped[list] = mapped_column(JSON, default=list)
    rate_limit_per_min: Mapped[int] = mapped_column(Integer, default=600)
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    created_at: Mapped[datetime] = _dt(default=utcnow)
    last_used_at: Mapped[datetime | None] = _dt(nullable=True)
    expires_at: Mapped[datetime | None] = _dt(nullable=True)
    revoked_at: Mapped[datetime | None] = _dt(nullable=True)


class Heartbeat(Base):
    __tablename__ = "service_heartbeats"
    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    last_seen: Mapped[datetime] = _dt(default=utcnow)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


class DetectionRule(Base):
    __tablename__ = "detection_rules"
    id: Mapped[uuid.UUID] = _uuid()
    rule_id: Mapped[str] = mapped_column(String(16), unique=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text)
    definition: Mapped[dict] = mapped_column(JSON)
    severity: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    prerequisites: Mapped[str] = mapped_column(Text, default="")
    updated_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    updated_at: Mapped[datetime] = _dt(default=utcnow)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[uuid.UUID] = _uuid()
    rule_key: Mapped[str] = mapped_column(String(16), index=True)
    rule_version: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16), default="new", index=True)
    group_values: Mapped[dict] = mapped_column(JSON, default=dict)
    dedup_key: Mapped[str] = mapped_column(String(512), index=True)
    correlation_key: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    context: Mapped[dict] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime] = _dt(index=True)
    last_seen: Mapped[datetime] = _dt()
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = _dt(default=utcnow)
    updated_at: Mapped[datetime] = _dt(default=utcnow)


class AlertEvent(Base):
    __tablename__ = "alert_events"
    alert_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("alerts.id"), primary_key=True)
    event_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("events.id"), primary_key=True, index=True)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[uuid.UUID] = _uuid()
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    affected_assets: Mapped[list] = mapped_column(JSON, default=list)
    resolution_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    opened_at: Mapped[datetime] = _dt(default=utcnow)
    closed_at: Mapped[datetime | None] = _dt(nullable=True)


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("incidents.id"), primary_key=True)
    alert_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("alerts.id"), primary_key=True)
    linked_at: Mapped[datetime] = _dt(default=utcnow)


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"
    id: Mapped[uuid.UUID] = _uuid()
    incident_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("incidents.id"), nullable=True, index=True)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("alerts.id"), nullable=True, index=True)
    author_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"))
    note: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = _dt(default=utcnow)


class ThreatIntel(Base):
    """Enrichment history + cache. provider 'local' rows are admin-managed indicators (never expire)."""
    __tablename__ = "threat_intelligence"
    id: Mapped[uuid.UUID] = _uuid()
    indicator: Mapped[str] = mapped_column(String(64), index=True)
    indicator_type: Mapped[str] = mapped_column(String(16), default="ip")
    provider: Mapped[str] = mapped_column(String(16), index=True)  # abuseipdb|virustotal|local
    status: Mapped[str] = mapped_column(String(24))  # ok|not_found|quota_exceeded|timeout|auth_error|error
    flagged: Mapped[bool | None] = mapped_column(Boolean, nullable=True, index=True)  # None = unknown, never inferred
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    checked_at: Mapped[datetime] = _dt(default=utcnow)
    expires_at: Mapped[datetime | None] = _dt(nullable=True)


class ProviderCredential(Base):
    __tablename__ = "provider_credentials"
    provider: Mapped[str] = mapped_column(String(16), primary_key=True)
    secret_encrypted: Mapped[str] = mapped_column(Text)
    last_test_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    last_test_at: Mapped[datetime | None] = _dt(nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    updated_at: Mapped[datetime] = _dt(default=utcnow)


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"
    id: Mapped[uuid.UUID] = _uuid()
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    created_at: Mapped[datetime] = _dt(default=utcnow)
    expires_at: Mapped[datetime] = _dt()
    used_at: Mapped[datetime | None] = _dt(nullable=True)


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"
    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = _dt(index=True)
