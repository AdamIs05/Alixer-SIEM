# this is made by Adam Iskandar @adamiiskandr
"""Report builders. Every report is a dict: title, generated_at, period (UTC), simulated flag, summary, sections[].
Sections are {heading, columns, rows} so JSON/CSV/PDF renderers stay trivial."""
import uuid
from collections import Counter, defaultdict
from datetime import timedelta
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session
from app.models import Alert, AlertEvent, Event, Incident, IncidentAlert, IngestionJob, InvestigationNote, LogSource, User
from app.utils.time import aware, utcnow

ROW_LIMIT = 5000
AUTH_FAIL = ("ssh_login_failed", "win_logon_failed", "win_logon_disabled_account")
AUTH_OK = ("ssh_login_success", "win_logon_success")
AUTH_RULES = ("ALX-001", "ALX-002", "ALX-003", "ALX-005", "ALX-006", "ALX-015")
TYPES = ("summary", "top_threat_sources", "authentication", "critical_alerts", "incident", "source_health")
PERIODS = {"daily": 1, "weekly": 7, "monthly": 30}
SEV_ORDER = ("critical", "high", "medium", "low", "informational")


def iso(dt):
    return aware(dt).isoformat() if dt else ""


def resolve_period(period: str | None, since, until):
    if since and until:
        since, until = aware(since), aware(until)
        if until <= since or until - since > timedelta(days=92):
            raise ValueError("since must be before until and the span at most 92 days")
        return since, until, "custom"
    until = utcnow()
    return until - timedelta(days=PERIODS.get(period or "daily", 1)), until, period or "daily"


def _base(db: Session, title: str, since, until, label: str, summary: dict, sections: list) -> dict:
    sim = db.scalar(select(func.count()).select_from(Event).join(LogSource, LogSource.id == Event.source_id)
                    .where(Event.timestamp >= since, Event.timestamp <= until, LogSource.simulated.is_(True))) or 0
    return {"title": title, "generated_at": utcnow().isoformat(), "period": {"label": label, "since": iso(since), "until": iso(until), "timezone": "UTC"},
            "contains_simulated_data": sim > 0, "simulated_event_count": sim, "summary": summary, "sections": sections}


def _alerts(db, since, until, **kw):
    q = select(Alert).where(Alert.first_seen >= since, Alert.first_seen <= until)
    if kw.get("severity"):
        q = q.where(Alert.severity.in_(kw["severity"]))
    return list(db.scalars(q.order_by(Alert.first_seen).limit(ROW_LIMIT)))


def summary(db, since, until, label, **_):
    ev = db.scalar(select(func.count()).select_from(Event).where(Event.timestamp >= since, Event.timestamp <= until))
    span = until - since
    prev = db.scalar(select(func.count()).select_from(Event).where(Event.timestamp >= since - span, Event.timestamp < since))
    alerts = _alerts(db, since, until)
    sev = Counter(a.severity for a in alerts)
    rules = Counter(a.rule_key for a in alerts)
    inc = Counter(i for (i,) in db.execute(select(Incident.status).where(Incident.opened_at >= since, Incident.opened_at <= until)))
    change = None if not prev else round((ev - prev) * 100 / prev, 1)
    trend = ("No events in the previous period to compare." if not prev else
             f"Event volume {'rose' if ev >= prev else 'fell'} {abs(change)}% versus the previous period of equal length ({prev} events).")
    return _base(db, "Security Summary", since, until, label, {"total_events": ev, "total_alerts": len(alerts), "events_previous_period": prev, "trend": trend}, [
        {"heading": "Alerts by severity", "columns": ["severity", "count"], "rows": [[s, sev.get(s, 0)] for s in SEV_ORDER]},
        {"heading": "Incidents opened, by status", "columns": ["status", "count"], "rows": [[k, v] for k, v in sorted(inc.items())]},
        {"heading": "Top rules by alert count", "columns": ["rule", "alerts"], "rows": [[k, v] for k, v in rules.most_common(10)]}])


def top_threat_sources(db, since, until, label, **_):
    counts = db.execute(select(Event.source_ip, func.count()).where(Event.timestamp >= since, Event.timestamp <= until, Event.source_ip.is_not(None))
                        .group_by(Event.source_ip).order_by(func.count().desc()).limit(25)).all()
    by_ip = defaultdict(list)
    for a in _alerts(db, since, until):
        ip = (a.group_values or {}).get("source_ip") or (a.group_values or {}).get("indicator")
        if ip:
            by_ip[ip].append(a)
    rows = [[ip, c, len(by_ip[ip]), ", ".join(sorted({a.rule_key for a in by_ip[ip]})), f"{iso(since)} → {iso(until)}"] for ip, c in counts]
    return _base(db, "Top Threat Sources", since, until, label, {"sources_listed": len(rows), "metric": "events with this source IP; alert count where the alert's group includes the IP"},
                 [{"heading": "Source IPs", "columns": ["source_ip", "events", "alerts", "related_rules", "time_range"], "rows": rows}])


def authentication(db, since, until, label, **_):
    rng = (Event.timestamp >= since, Event.timestamp <= until)
    fails = db.scalar(select(func.count()).select_from(Event).where(*rng, Event.event_type.in_(AUTH_FAIL)))
    oks = db.scalar(select(func.count()).select_from(Event).where(*rng, Event.event_type.in_(AUTH_OK)))
    failed_n = func.sum(case((Event.event_type.in_(AUTH_FAIL), 1), else_=0))
    ok_n = func.sum(case((Event.event_type.in_(AUTH_OK), 1), else_=0))
    users = db.execute(select(Event.username, failed_n, ok_n).where(*rng, Event.event_type.in_(AUTH_FAIL + AUTH_OK), Event.username.is_not(None))
                       .group_by(Event.username)).all()
    u = {name: [int(f or 0), int(o or 0)] for name, f, o in users}
    hosts = db.execute(select(Event.hostname, func.count()).where(*rng, Event.event_type.in_(AUTH_FAIL), Event.hostname.is_not(None))
                       .group_by(Event.hostname).order_by(func.count().desc()).limit(15)).all()
    al = [a for a in _alerts(db, since, until) if a.rule_key in AUTH_RULES]
    return _base(db, "Authentication Report", since, until, label, {"failed_logins": fails, "successful_logins": oks, "auth_alerts": len(al)}, [
        {"heading": "Affected users", "columns": ["username", "failed", "successful"], "rows": [[k, v[0], v[1]] for k, v in sorted(u.items(), key=lambda x: -x[1][0])[:25]]},
        {"heading": "Hosts with failures", "columns": ["hostname", "failed_logins"], "rows": [[h, c] for h, c in hosts]},
        {"heading": "Detection outcomes", "columns": ["rule", "severity", "title", "events", "status"], "rows": [[a.rule_key, a.severity, a.title, a.event_count, a.status] for a in al]}])


def _assignee(db, a):
    u = db.get(User, a.assignee_id) if a.assignee_id else None
    return u.username if u else ""


def critical_alerts(db, since, until, label, **_):
    al = _alerts(db, since, until, severity=("critical",))
    rows = [[str(a.id), a.rule_key, a.title, iso(a.first_seen), iso(a.last_seen), a.event_count, a.status, _assignee(db, a), a.description] for a in al]
    return _base(db, "Critical Alert Report", since, until, label, {"critical_alerts": len(al)},
                 [{"heading": "Critical alerts (evidence: see alert detail / event IDs below)", "columns": ["id", "rule", "title", "first_seen", "last_seen", "events", "status", "assignee", "explanation"], "rows": rows}] + [
                     {"heading": f"Evidence event IDs for {a.rule_key} {a.title[:40]}", "columns": ["event_id"],
                      "rows": [[str(e)] for e in db.scalars(select(AlertEvent.event_id).where(AlertEvent.alert_id == a.id).limit(50))]} for a in al[:10]])


def incident_report(db, incident_id: uuid.UUID, **_):
    i = db.get(Incident, incident_id)
    if not i:
        raise LookupError("Incident not found")
    links = db.execute(select(Alert).join(IncidentAlert, IncidentAlert.alert_id == Alert.id).where(IncidentAlert.incident_id == i.id).order_by(Alert.first_seen)).scalars().all()
    notes = db.execute(select(InvestigationNote, User.username).join(User, User.id == InvestigationNote.author_id).where(InvestigationNote.incident_id == i.id).order_by(InvestigationNote.created_at)).all()
    since, until = aware(i.opened_at), aware(i.closed_at) if i.closed_at else utcnow()
    return _base(db, f"Incident Report: {i.title}", since, until, "incident", {
        "status": i.status, "severity": i.severity, "opened_at": iso(i.opened_at), "closed_at": iso(i.closed_at), "assignee": db.get(User, i.assignee_id).username if i.assignee_id else "",
        "affected_assets": ", ".join(i.affected_assets or []), "description": i.description, "resolution": i.resolution_notes or ""}, [
        {"heading": "Related alerts", "columns": ["rule", "severity", "title", "first_seen", "events", "status"], "rows": [[a.rule_key, a.severity, a.title, iso(a.first_seen), a.event_count, a.status] for a in links]},
        {"heading": "Investigation notes", "columns": ["time", "author", "note"], "rows": [[iso(n.created_at), u, n.note] for n, u in notes]}])


def source_health(db, since, until, label, **_):
    rows = []
    for s in db.scalars(select(LogSource).order_by(LogSource.name)):
        vol = db.scalar(select(func.count()).select_from(Event).where(Event.source_id == s.id, Event.timestamp >= since, Event.timestamp <= until))
        failed = db.scalar(select(func.count()).select_from(IngestionJob).where(IngestionJob.source_id == s.id, IngestionJob.status == "failed", IngestionJob.created_at >= since))
        rate = round(s.rejected_count * 100 / s.total_count, 2) if s.total_count else 0.0
        rows.append([s.name, s.source_type, s.method, s.status, iso(s.last_event_at), vol, s.total_count, s.rejected_count, f"{rate}%", failed, "yes" if s.simulated else "no"])
    return _base(db, "Log Source Health", since, until, label, {"sources": len(rows)},
                 [{"heading": "Sources", "columns": ["name", "type", "method", "status", "last_seen", "events_in_period", "total_processed", "rejected", "error_rate", "failed_jobs", "simulated"], "rows": rows}])


BUILDERS = {"summary": summary, "top_threat_sources": top_threat_sources, "authentication": authentication,
            "critical_alerts": critical_alerts, "source_health": source_health}
