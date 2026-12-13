# Report endpoint: builds a report for a period and returns it as JSON, CSV or PDF.
import uuid
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session
from app.api.deps import ALL_ROLES, require_roles
from app.core.database import get_db
from app.models import User
from app.services import audit
from app.services.reporting import builders, render

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/types")
def types(_: User = Depends(require_roles(*ALL_ROLES))):
    return {"types": builders.TYPES, "periods": list(builders.PERIODS), "formats": list(render.RENDER)}


@router.get("")
def generate(type: str = Query("summary", pattern="^(summary|top_threat_sources|authentication|critical_alerts|incident|source_health)$"),
             period: str = Query("daily", pattern="^(daily|weekly|monthly)$"), since: datetime | None = None, until: datetime | None = None,
             format: str = Query("json", pattern="^(json|csv|pdf)$"), incident_id: uuid.UUID | None = None, download: bool = False,
             user: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    try:
        if type == "incident":
            if not incident_id:
                raise HTTPException(422, "incident_id is required for the incident report")
            rep = builders.incident_report(db, incident_id)
        else:
            s, u, label = builders.resolve_period(period, since, until)
            rep = builders.BUILDERS[type](db, s, u, label)
    except LookupError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(422, str(e))
    audit.record(db, "report_generated", user.id, "report", type, format=format, period=rep["period"]["label"])
    fn, mime = render.RENDER[format]
    body = fn(rep)
    if format == "json" and not download:
        return rep
    return Response(body, media_type=mime, headers={"Content-Disposition": f'attachment; filename="alixer-{type}.{format}"'})
