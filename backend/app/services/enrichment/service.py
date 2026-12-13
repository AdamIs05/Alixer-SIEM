# this is made by Adam Iskandar @adamiiskandr
# Threat intelligence logic: provider lookups, result caching, local indicators, and re-evaluation of the indicator rule when something is flagged.
import ipaddress
from datetime import timedelta
from sqlalchemy import or_, select
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models import DetectionRule, ProviderCredential, ThreatIntel
from app.services.enrichment import providers
from app.services.enrichment.crypto import decrypt, encrypt
from app.utils.time import aware, utcnow

PROVIDERS = tuple(providers.ADAPTERS)


class LookupError_(ValueError):
    pass


def normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise LookupError_("Not a valid IP address")


def get_secret(db: Session, provider: str) -> str | None:
    row = db.get(ProviderCredential, provider)
    return decrypt(row.secret_encrypted) if row else None


def set_secret(db: Session, provider: str, key: str, user_id) -> None:
    row = db.get(ProviderCredential, provider)
    if row is None:
        row = ProviderCredential(provider=provider, secret_encrypted="")
        db.add(row)
    row.secret_encrypted, row.updated_by, row.updated_at = encrypt(key), user_id, utcnow()
    row.last_test_status = row.last_test_at = None
    db.commit()


def delete_secret(db: Session, provider: str) -> bool:
    row = db.get(ProviderCredential, provider)
    if row:
        db.delete(row)
        db.commit()
    return bool(row)


def row_out(r: ThreatIntel, cached: bool = False) -> dict:
    return {"id": str(r.id), "indicator": r.indicator, "provider": r.provider, "status": r.status, "flagged": r.flagged,
            "result": r.result, "note": r.note, "checked_at": aware(r.checked_at).isoformat(), "cached": cached,
            "expires_at": aware(r.expires_at).isoformat() if r.expires_at else None,
            "disclaimer": "External reputation data is context, not proof." if r.provider != "local" else "Manually added indicator."}


def _store(db, ip, provider, status, flagged, result, ttl: timedelta) -> ThreatIntel:
    now = utcnow()
    r = ThreatIntel(indicator=ip, provider=provider, status=status, flagged=flagged, result=result, checked_at=now, expires_at=now + ttl)
    db.add(r)
    db.commit()
    return r


def lookup(db: Session, ip: str, force: bool = False, only: list[str] | None = None) -> list[dict]:
    ip = normalize_ip(ip)
    s, now, out = get_settings(), utcnow(), []
    for loc in db.scalars(select(ThreatIntel).where(ThreatIntel.indicator == ip, ThreatIntel.provider == "local")):
        out.append(row_out(loc, cached=True))
    public = ipaddress.ip_address(ip).is_global
    client = None
    for prov in (only or PROVIDERS):
        if not public:
            out.append({"provider": prov, "status": "skipped_non_public", "flagged": None, "cached": False,
                        "note": "Private/reserved addresses are never sent to external providers."})
            continue
        key = get_secret(db, prov)
        if not key:
            out.append({"provider": prov, "status": "no_credentials", "flagged": None, "cached": False})
            continue
        cached = db.scalar(select(ThreatIntel).where(ThreatIntel.indicator == ip, ThreatIntel.provider == prov,
                                                     ThreatIntel.expires_at > now).order_by(ThreatIntel.checked_at.desc()).limit(1))
        if cached and not force:
            out.append(row_out(cached, cached=True))
            continue
        client = client or providers.make_client()
        status, flagged, result = providers.ADAPTERS[prov](client, key, ip)
        ttl = timedelta(hours=s.ti_cache_ttl_hours) if status in ("ok", "not_found") else timedelta(minutes=s.ti_failure_ttl_minutes)
        row = _store(db, ip, prov, status, flagged, result, ttl)
        if status == "quota_exceeded":  # back off for the failure TTL; do not hammer a depleted quota
            pass
        out.append(row_out(row))
    if client:
        client.close()
    if any(o.get("flagged") for o in out):
        rescan(db, ip)
    return out


def add_local(db: Session, ip: str, note: str, user_id) -> ThreatIntel:
    ip = normalize_ip(ip)
    r = ThreatIntel(indicator=ip, provider="local", status="ok", flagged=True, result={"source": "manual"}, note=note[:500],
                    created_by=user_id, expires_at=None)
    db.add(r)
    db.commit()
    rescan(db, ip)
    return r


def flagged_set(db: Session, ips: set[str] | None = None) -> set[str]:
    q = select(ThreatIntel.indicator).where(ThreatIntel.flagged.is_(True), or_(ThreatIntel.expires_at.is_(None), ThreatIntel.expires_at > utcnow()))
    if ips is not None:
        q = q.where(ThreatIntel.indicator.in_(ips))
    return set(db.scalars(q))


def rescan(db: Session, ip: str) -> None:
    """A new flagged indicator: re-run the indicator rule over the last 31 days of events."""
    from app.services.detection.engine import evaluate_rule
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == "ALX-010", DetectionRule.enabled.is_(True)))
    if rule:
        now = utcnow()
        evaluate_rule(db, rule, now - timedelta(days=31), now)


def cached_for(db: Session, ips: list[str]) -> list[dict]:
    now, out = utcnow(), []
    for ip in dict.fromkeys(i for i in ips if i):
        rows = db.scalars(select(ThreatIntel).where(ThreatIntel.indicator == ip).order_by(ThreatIntel.checked_at.desc()).limit(10))
        seen = set()
        for r in rows:
            if r.provider in seen or (r.expires_at and aware(r.expires_at) < now):
                continue
            seen.add(r.provider)
            out.append(row_out(r, cached=True))
    return out
