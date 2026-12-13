# Threat intelligence endpoints: provider key management, IP lookups with caching, lookup history, and locally managed indicators.
import time
import uuid
from collections import defaultdict, deque
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.api.deps import ADMIN, ALL_ROLES, TRIAGE, require_roles
from app.core.database import get_db
from app.models import ProviderCredential, ThreatIntel, User
from app.services import audit
from app.services.enrichment import service as ti
from app.utils.time import aware, utcnow

router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])
_hits: dict = defaultdict(deque)
LOOKUPS_PER_MIN = 20


class LookupIn(BaseModel):
    indicator: str = Field(min_length=2, max_length=64)
    force: bool = False


class KeyIn(BaseModel):
    api_key: str = Field(min_length=8, max_length=256)


class LocalIn(BaseModel):
    indicator: str = Field(min_length=2, max_length=64)
    note: str = Field(default="", max_length=500)


def _check_provider(p: str):
    if p not in ti.PROVIDERS:
        raise HTTPException(404, f"Unknown provider; choose one of {list(ti.PROVIDERS)}")


@router.get("/providers")
def providers(_: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    """Never returns key material, only whether a key is configured."""
    out = []
    for p in ti.PROVIDERS:
        row = db.get(ProviderCredential, p)
        out.append({"provider": p, "configured": bool(row), "last_test_status": row.last_test_status if row else None,
                    "last_test_at": aware(row.last_test_at).isoformat() if row and row.last_test_at else None})
    return out


@router.put("/providers/{provider}", status_code=204)
def set_key(provider: str, body: KeyIn, actor: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    _check_provider(provider)
    ti.set_secret(db, provider, body.api_key.strip(), actor.id)
    audit.record(db, "ti_credential_set", actor.id, "provider", provider)  # key itself is never logged


@router.delete("/providers/{provider}", status_code=204)
def remove_key(provider: str, actor: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    _check_provider(provider)
    ti.delete_secret(db, provider)
    audit.record(db, "ti_credential_removed", actor.id, "provider", provider)


@router.post("/providers/{provider}/test")
def test_key(provider: str, actor: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    _check_provider(provider)
    if not ti.get_secret(db, provider):
        raise HTTPException(409, "No credential configured for this provider")
    res = ti.lookup(db, "8.8.8.8", force=True, only=[provider])[-1]  # a well-known public resolver; consumes one quota unit
    row = db.get(ProviderCredential, provider)
    row.last_test_status, row.last_test_at = res["status"], utcnow()
    db.commit()
    return {"provider": provider, "status": res["status"], "ok": res["status"] in ("ok", "not_found")}


@router.post("/lookup")
def do_lookup(body: LookupIn, user: User = Depends(require_roles(*TRIAGE)), db: Session = Depends(get_db)):
    q, now = _hits[user.id], time.monotonic()
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= LOOKUPS_PER_MIN:
        raise HTTPException(429, "Lookup rate limit reached; try again in a minute")
    q.append(now)
    try:
        results = ti.lookup(db, body.indicator, force=body.force)
    except ti.LookupError_ as e:
        raise HTTPException(422, str(e))
    audit.record(db, "ti_lookup", user.id, "indicator", body.indicator.strip()[:64])
    return {"indicator": body.indicator.strip(), "results": results}


@router.get("/history")
def history(indicator: str | None = Query(None, max_length=64), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
            _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    stmt = select(ThreatIntel)
    if indicator:
        stmt = stmt.where(ThreatIntel.indicator == indicator)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(ThreatIntel.checked_at.desc()).limit(limit).offset(offset))
    return {"total": total, "items": [ti.row_out(r) for r in rows]}


@router.get("/indicators")
def list_local(_: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    return [ti.row_out(r) for r in db.scalars(select(ThreatIntel).where(ThreatIntel.provider == "local").order_by(ThreatIntel.checked_at.desc()))]


@router.post("/indicators", status_code=201)
def add_local(body: LocalIn, actor: User = Depends(require_roles(*ADMIN, "soc_manager")), db: Session = Depends(get_db)):
    try:
        r = ti.add_local(db, body.indicator, body.note, actor.id)
    except ti.LookupError_ as e:
        raise HTTPException(422, str(e))
    audit.record(db, "ti_indicator_added", actor.id, "indicator", r.indicator, note=body.note[:100])
    return ti.row_out(r)


@router.delete("/indicators/{ind_id}", status_code=204)
def delete_local(ind_id: uuid.UUID, actor: User = Depends(require_roles(*ADMIN, "soc_manager")), db: Session = Depends(get_db)):
    r = db.get(ThreatIntel, ind_id)
    if not r or r.provider != "local":
        raise HTTPException(404, "Indicator not found")
    db.delete(r)
    db.commit()
    audit.record(db, "ti_indicator_removed", actor.id, "indicator", r.indicator)
