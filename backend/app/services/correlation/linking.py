"""Correlation = shared entity (source IP, else host) + time proximity. It links, it does not claim causation."""
from datetime import timedelta
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models import Alert
from app.utils.time import aware

WINDOW = timedelta(hours=1)
NOTE = "Related by shared entity and time proximity only; this does not establish causation."


def correlation_key_for(gv: dict) -> str | None:
    for f in ("indicator", "source_ip", "hostname", "username"):
        if gv.get(f):
            return f"{f}:{gv[f]}"
    return None


def related_alerts(db: Session, alert: Alert) -> list[Alert]:
    keys = {alert.correlation_key} - {None}
    gv = alert.group_values or {}
    if (gv.get("source_ip") or gv.get("indicator")) and gv.get("hostname"):  # also relate via the same host
        keys.add(f"hostname:{gv['hostname']}")
    if gv.get("indicator"):
        keys.add(f"source_ip:{gv['indicator']}")
    if not keys:
        return []
    cand = db.scalars(select(Alert).where(Alert.correlation_key.in_(keys), Alert.id != alert.id))
    lo, hi = aware(alert.first_seen) - WINDOW, aware(alert.last_seen) + WINDOW
    return sorted((a for a in cand if aware(a.last_seen) >= lo and aware(a.first_seen) <= hi),
                  key=lambda a: aware(a.first_seen))
