# Ingestion endpoints: file upload with validation, REST single/batch ingestion with API keys, job status, and API key administration.
import hashlib
import json
import os
import secrets
import uuid
from typing import Annotated
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress
from datetime import datetime
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.deps import ADMIN, ALL_ROLES, TRIAGE, api_key_auth, hash_key, require_roles
from app.core.database import get_db
from app.models import ApiKey, IngestionError, IngestionJob, LogSource, User
from app.services import audit
from app.services.ingestion.jobs import create_job
from app.services.parsing import PARSERS

router = APIRouter(tags=["ingestion"])
MAX_UPLOAD = 10 * 1024 * 1024
MAX_BATCH = 1000
EXTS = {"log", "txt", "json", "jsonl", "csv"}
SOURCE_TYPES = "^(linux|windows|firewall|network|application|generic)$"


class SourceRef(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    type: str = Field(pattern=SOURCE_TYPES)


class EventIn(BaseModel):
    model_config = ConfigDict(extra="allow")
    timestamp: datetime
    event_type: str = Field(min_length=1, max_length=64)
    hostname: str | None = Field(default=None, max_length=255)
    username: str | None = Field(default=None, max_length=255)
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    message: str | None = Field(default=None, max_length=4000)
    severity: str | None = None


class SingleIn(BaseModel):
    source: SourceRef
    event: EventIn


class BatchIn(BaseModel):
    source: SourceRef
    events: list[EventIn] = Field(min_length=1, max_length=MAX_BATCH)


def _rest_source(db: Session, ref: SourceRef) -> LogSource:
    src = db.scalar(select(LogSource).where(LogSource.name == ref.name))
    if src is None:
        src = LogSource(name=ref.name, source_type=ref.type, method="rest", parser="json_generic")
        db.add(src)
        db.commit()
    elif src.method != "rest":
        raise HTTPException(409, "A source with this name exists with a different ingestion method")
    return src


def _enqueue(db, key: ApiKey, ref: SourceRef, events: list[EventIn]):
    src = _rest_source(db, ref)
    payload = json.dumps([e.model_dump(mode="json", exclude_none=True) for e in events])
    job = create_job(db, src, "rest", payload, "json_generic", user_id=key.id)
    return {"job_id": str(job.id), "accepted": len(events), "status": "pending"}


@router.post("/ingest/events", status_code=202)
def ingest_event(body: SingleIn, key: ApiKey = Depends(api_key_auth), db: Session = Depends(get_db)):
    return _enqueue(db, key, body.source, [body.event])


@router.post("/ingest/batch", status_code=202)
def ingest_batch(body: BatchIn, key: ApiKey = Depends(api_key_auth), db: Session = Depends(get_db)):
    return _enqueue(db, key, body.source, body.events)


@router.post("/ingest/files", status_code=202)
async def upload_files(files: Annotated[list[UploadFile], File()], source_id: Annotated[uuid.UUID, Form()],
                       parser: Annotated[str | None, Form()] = None, force: Annotated[bool, Form()] = False,
                       user: User = Depends(require_roles(*TRIAGE)), db: Session = Depends(get_db)):
    src = db.get(LogSource, source_id)
    if not src:
        raise HTTPException(404, "Source not found")
    if parser and parser not in PARSERS:
        raise HTTPException(422, f"Unknown parser; choose one of {sorted(PARSERS)}")
    if not files or len(files) > 10:
        raise HTTPException(422, "Upload between 1 and 10 files")
    jobs = []
    for f in files:
        name = os.path.basename(f.filename or "")
        if name.rsplit(".", 1)[-1].lower() not in EXTS or "." not in name:
            raise HTTPException(422, f"Unsupported file type: allowed {sorted(EXTS)}")
        data = await f.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD:
            raise HTTPException(413, f"File exceeds {MAX_UPLOAD // 1024 // 1024} MB limit")
        if b"\x00" in data:
            raise HTTPException(422, "Binary content rejected")
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise HTTPException(422, "File must be UTF-8 text")
        digest = hashlib.sha256(text.encode()).hexdigest()
        if not force and db.scalar(select(IngestionJob.id).where(
                IngestionJob.source_id == src.id, IngestionJob.content_sha256 == digest,
                IngestionJob.status.in_(("pending", "running", "completed", "completed_with_errors")))):
            raise HTTPException(409, f"{name}: identical content was already ingested for this source (use force to override)")
        job = create_job(db, src, "file", text, parser, name, user.id)
        audit.record(db, "file_uploaded", user.id, "ingestion_job", job.id, filename=name, size=len(data))
        jobs.append({"job_id": str(job.id), "filename": name, "status": job.status})
    return {"jobs": jobs}


def job_out(j: IngestionJob) -> dict:
    return {k: (v.isoformat() if isinstance(v, datetime) else str(v) if isinstance(v, uuid.UUID) else v) for k, v in {
        "id": j.id, "source_id": j.source_id, "method": j.method, "parser": j.parser, "filename": j.filename,
        "status": j.status, "size_bytes": j.size_bytes, "total_count": j.total_count, "accepted_count": j.accepted_count,
        "duplicate_count": j.duplicate_count, "error_count": j.error_count, "error_summary": j.error_summary,
        "created_at": j.created_at, "started_at": j.started_at, "finished_at": j.finished_at}.items()}


@router.get("/ingest/jobs")
def list_jobs(limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0),
              _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    rows = db.scalars(select(IngestionJob).order_by(IngestionJob.created_at.desc()).limit(limit).offset(offset))
    return [job_out(j) for j in rows]


@router.get("/ingest/jobs/{job_id}")
def get_job(job_id: uuid.UUID, _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    j = db.get(IngestionJob, job_id)
    if not j:
        raise HTTPException(404, "Job not found")
    errs = db.scalars(select(IngestionError).where(IngestionError.job_id == j.id).order_by(IngestionError.line_no).limit(50))
    return {**job_out(j), "errors": [{"line_no": e.line_no, "error": e.error, "raw": e.raw[:300]} for e in errs]}


# ---- API keys (admin) ----
class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    rate_limit_per_min: int = Field(default=600, ge=1, le=100000)
    expires_at: datetime | None = None


@router.post("/api-keys", status_code=201)
def create_key(body: KeyIn, actor: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    raw = "alx_" + secrets.token_urlsafe(32)
    k = ApiKey(name=body.name, key_hash=hash_key(raw), prefix=raw[:8], scopes=["ingest"],
               rate_limit_per_min=body.rate_limit_per_min, created_by=actor.id, expires_at=body.expires_at)
    db.add(k)
    db.commit()
    audit.record(db, "api_key_created", actor.id, "api_key", k.id, name=body.name)
    return {"id": str(k.id), "name": k.name, "api_key": raw, "note": "Store this now; it is shown only once."}


@router.get("/api-keys")
def list_keys(_: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    return [{"id": str(k.id), "name": k.name, "prefix": k.prefix, "scopes": k.scopes, "created_at": k.created_at,
             "last_used_at": k.last_used_at, "revoked_at": k.revoked_at} for k in db.scalars(select(ApiKey).order_by(ApiKey.created_at))]


@router.post("/api-keys/{key_id}/revoke", status_code=204)
def revoke_key(key_id: uuid.UUID, actor: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    from app.utils.time import utcnow
    k = db.get(ApiKey, key_id)
    if not k:
        raise HTTPException(404, "Key not found")
    k.revoked_at = utcnow()
    db.commit()
    audit.record(db, "api_key_revoked", actor.id, "api_key", k.id)
