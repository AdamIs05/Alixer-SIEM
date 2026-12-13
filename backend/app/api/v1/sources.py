# Log source endpoints: register sources, choose a parser, and view ingestion counters and status.
import uuid
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.api.deps import ADMIN, ALL_ROLES, require_roles
from app.api.v1.ingest import SOURCE_TYPES
from app.core.database import get_db
from app.models import LogSource, User
from app.services import audit
from app.services.parsing import PARSERS

router = APIRouter(prefix="/sources", tags=["sources"])


class SourceIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    source_type: str = Field(pattern=SOURCE_TYPES)
    method: str = Field(pattern="^(upload|rest|syslog)$")
    parser: str
    hostname: str | None = Field(default=None, max_length=255)
    address: str | None = Field(default=None, max_length=64)
    simulated: bool = False


class SourcePatch(BaseModel):
    status: str | None = Field(default=None, pattern="^(active|inactive|error|unverified)$")
    parser: str | None = None
    hostname: str | None = None
    address: str | None = None
    simulated: bool | None = None


def src_out(s: LogSource) -> dict:
    return {"id": str(s.id), "name": s.name, "hostname": s.hostname, "address": s.address, "source_type": s.source_type,
            "method": s.method, "parser": s.parser, "parser_version": PARSERS[s.parser].version if s.parser in PARSERS else None,
            "status": s.status, "simulated": s.simulated, "last_event_at": s.last_event_at,
            "accepted_count": s.accepted_count, "rejected_count": s.rejected_count, "total_count": s.total_count}


@router.get("")
def list_sources(_: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    return [src_out(s) for s in db.scalars(select(LogSource).order_by(LogSource.name))]


@router.get("/parsers")
def parsers(_: User = Depends(require_roles(*ALL_ROLES))):
    return [{"name": p.name, "version": p.version} for p in PARSERS.values()]


@router.post("", status_code=201)
def create_source(body: SourceIn, actor: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    if body.parser not in PARSERS:
        raise HTTPException(422, f"Unknown parser; choose one of {sorted(PARSERS)}")
    s = LogSource(**body.model_dump())
    db.add(s)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "A source with this name already exists")
    audit.record(db, "source_created", actor.id, "log_source", s.id, name=s.name)
    return src_out(s)


@router.patch("/{source_id}")
def patch_source(source_id: uuid.UUID, body: SourcePatch, actor: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    s = db.get(LogSource, source_id)
    if not s:
        raise HTTPException(404, "Source not found")
    ch = body.model_dump(exclude_unset=True)
    if ch.get("parser") and ch["parser"] not in PARSERS:
        raise HTTPException(422, "Unknown parser")
    for k, v in ch.items():
        setattr(s, k, v)
    db.commit()
    audit.record(db, "source_updated", actor.id, "log_source", s.id, changes=ch)
    return src_out(s)
