# this is made by Adam Iskandar @adamiiskandr
"""Rule evaluation.

Window semantics: a window starting at event i covers [t_i, t_i + window) -- start inclusive, end exclusive.
A window fires when its metric (event count, or distinct-value count) >= threshold.
Evaluation uses *event* timestamps, so late-arriving events are handled by re-evaluating the affected range;
evidence links are unique (alert_id, event_id), making re-runs idempotent.
Suppression: firing events closer together than suppression_seconds form one episode, and an episode within
suppression_seconds of an open alert with the same rule+group is merged into it. Evidence is never discarded.
"""
import json
from collections import defaultdict
from datetime import datetime, timedelta
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.models import Alert, AlertEvent, DetectionRule, Event
from app.services.correlation.linking import correlation_key_for
from app.utils.time import aware, utcnow

CLOSED = ("resolved", "false_positive")
ASSUMPTION = ("Alerts reflect events observed in the same group and time window; temporal proximity "
              "is not evidence of causation.")


def get(ev: Event, field: str):
    if field.startswith("metadata."):
        return (ev.meta or {}).get(field[9:])
    return getattr(ev, field, None)


def _gkey(ev, fields):
    return tuple(get(ev, f) if not hasattr(get(ev, f), "hex") else str(get(ev, f)) for f in fields)


def _episodes(evs: list[Event], member_ids: set, gap: int) -> list[list[Event]]:
    members = [e for e in evs if e.id in member_ids]
    out: list[list[Event]] = []
    for e in members:
        if out and (aware(e.timestamp) - aware(out[-1][-1].timestamp)).total_seconds() <= gap:
            out[-1].append(e)
        else:
            out.append([e])
    return out


def _threshold_groups(d: dict, events: list[Event]):
    types, window = set(d["match"]["event_type"]), d["threshold"]["window_seconds"]
    need, distinct, req = d["threshold"]["count"], d["threshold"].get("distinct"), d.get("require_fields", [])
    groups = defaultdict(list)
    for e in events:
        if e.event_type in types and all(get(e, f) is not None for f in req):
            groups[_gkey(e, d["group_by"])].append(e)
    for key, evs in groups.items():
        evs.sort(key=lambda e: aware(e.timestamp))
        members, j = set(), 0
        for i in range(len(evs)):
            end = aware(evs[i].timestamp) + timedelta(seconds=window)
            j = max(j, i)
            while j < len(evs) and aware(evs[j].timestamp) < end:
                j += 1
            win = evs[i:j]
            metric = len({get(e, distinct) for e in win if get(e, distinct) is not None}) if distinct else len(win)
            if metric >= need:
                members.update(e.id for e in win)
        if members:
            yield key, evs, members


def _sequence_groups(d: dict, events: list[Event]):
    fail, ok = set(d["failure_types"]), set(d["success_types"])
    need, window, req = d["threshold"]["count"], d["threshold"]["window_seconds"], d.get("require_fields", [])
    groups = defaultdict(list)
    for e in events:
        if e.event_type in fail | ok and all(get(e, f) is not None for f in req):
            groups[_gkey(e, d["group_by"])].append(e)
    for key, evs in groups.items():
        evs.sort(key=lambda e: aware(e.timestamp))
        members = set()
        for s in (e for e in evs if e.event_type in ok):
            ts = aware(s.timestamp)
            fails = [f for f in evs if f.event_type in fail and ts - timedelta(seconds=window) <= aware(f.timestamp) < ts]
            if len(fails) >= need:
                members.update(f.id for f in fails)
                members.add(s.id)
        if members:
            yield key, evs, members


def _indicator_groups(db: Session, d: dict, lo: datetime, hi: datetime):
    from app.services.enrichment.service import flagged_set
    flagged = flagged_set(db)
    if not flagged:
        return
    fields = d["fields"]
    conds = [getattr(Event, f).in_(flagged) for f in fields]
    from sqlalchemy import or_
    events = list(db.scalars(select(Event).where(Event.timestamp >= lo, Event.timestamp <= hi, or_(*conds))))
    groups = defaultdict(list)
    for e in events:
        for f in fields:
            v = getattr(e, f)
            if v in flagged:
                groups[(v, e.hostname)].append(e)
    for (ind, host), evs in groups.items():
        evs.sort(key=lambda e: aware(e.timestamp))
        yield (ind, host), evs, {e.id for e in evs}


def _describe(rule: DetectionRule, d: dict, gv: dict, n: int) -> str:
    if d.get("kind") == "indicator_match":
        return (f"{n} events involve indicator {gv.get('indicator')}, which is flagged by threat intelligence or a local list "
                f"(external reputation is context, not proof). {ASSUMPTION}")
    t = d["threshold"]
    what = f"{t['count']} distinct {t['distinct']} values" if t.get("distinct") else f"{t['count']} events"
    base = f"{n} matching events; rule fires at {what} within {t['window_seconds']}s, grouped by {', '.join(d['group_by'])}"
    return f"{base} (group: {json.dumps(gv, sort_keys=True)}). {ASSUMPTION}"


def _upsert(db: Session, rule: DetectionRule, d: dict, gv: dict, ep: list[Event]) -> tuple[Alert, bool]:
    dkey = f"{rule.rule_id}|{json.dumps(gv, sort_keys=True)}"
    first, last = aware(ep[0].timestamp), aware(ep[-1].timestamp)
    pad = timedelta(seconds=d.get("suppression_seconds", 0))
    alert = None
    for a in db.scalars(select(Alert).where(Alert.dedup_key == dkey, Alert.status.notin_(CLOSED)).order_by(Alert.last_seen.desc())):
        if aware(a.last_seen) + pad >= first and aware(a.first_seen) - pad <= last:
            alert = a
            break
    created = alert is None
    if created:
        alert = Alert(rule_key=rule.rule_id, rule_version=rule.version,
                      title=f"{rule.name}: " + ", ".join(f"{k}={v}" for k, v in gv.items() if v),
                      severity=rule.severity, group_values=gv, dedup_key=dkey, first_seen=first, last_seen=last,
                      correlation_key=correlation_key_for(gv), description="", event_count=0, context={})
        db.add(alert)
        db.flush()
    else:
        alert.first_seen, alert.last_seen = min(aware(alert.first_seen), first), max(aware(alert.last_seen), last)
    have = set(db.scalars(select(AlertEvent.event_id).where(AlertEvent.alert_id == alert.id)))
    for e in ep:
        if e.id not in have:
            db.add(AlertEvent(alert_id=alert.id, event_id=e.id))
    db.flush()
    alert.event_count = db.scalar(select(func.count()).select_from(AlertEvent).where(AlertEvent.alert_id == alert.id))
    alert.description = _describe(rule, d, gv, alert.event_count)
    alert.context = {"rule_id": rule.rule_id, "rule_version": rule.version, "definition": d, "assumption": ASSUMPTION}
    alert.updated_at = utcnow()
    return alert, created


def evaluate_rule(db: Session, rule: DetectionRule, since: datetime, until: datetime, persist: bool = True) -> list[dict]:
    d = rule.definition
    if d.get("kind") not in ("threshold", "sequence", "indicator_match"):
        return []
    window = d["threshold"]["window_seconds"]
    lo, hi = since - timedelta(seconds=window), until + timedelta(seconds=window)
    if d["kind"] == "indicator_match":
        gen = _indicator_groups(db, d, lo, hi)
        group_names = ["indicator", "hostname"]
    else:
        types = set(d["match"]["event_type"]) if d["kind"] == "threshold" else set(d["failure_types"]) | set(d["success_types"])
        events = list(db.scalars(select(Event).where(Event.event_type.in_(types), Event.timestamp >= lo, Event.timestamp <= hi)))
        gen = _threshold_groups(d, events) if d["kind"] == "threshold" else _sequence_groups(d, events)
        group_names = d["group_by"]
    results = []
    for key, evs, members in gen:
        gv = dict(zip(group_names, key))
        for ep in _episodes(evs, members, d.get("suppression_seconds", 0)):
            info = {"rule_id": rule.rule_id, "group": gv, "event_count": len(ep),
                    "first_seen": aware(ep[0].timestamp).isoformat(), "last_seen": aware(ep[-1].timestamp).isoformat()}
            if persist:
                alert, created = _upsert(db, rule, d, gv, ep)
                info.update(alert_id=str(alert.id), created=created)
            results.append(info)
    if persist:
        db.commit()
    return results


def run_detection(db: Session, since: datetime, until: datetime) -> list[dict]:
    out = []
    for rule in db.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True))):
        out += evaluate_rule(db, rule, since, until)
    return out
