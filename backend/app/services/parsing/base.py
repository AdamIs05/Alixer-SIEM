# Shared parser types and helpers: timestamp handling in UTC, IP validation and tolerant field lookup.
import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


class ParseError(Exception):
    """A record that cannot be normalized. Quarantined; never crashes the worker."""


@dataclass
class Record:
    raw: str
    data: dict | None = None
    error: str | None = None


@dataclass
class Ctx:
    received_at: datetime
    source_type: str = "generic"
    default_hostname: str | None = None


SEVERITIES = ("informational", "low", "medium", "high", "critical")


def valid_ip(value) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return None


def parse_iso(value: str) -> tuple[datetime, dict]:
    """Return UTC datetime plus metadata about the original timestamp. Naive input is assumed UTC (recorded)."""
    s = str(value).strip()
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError as e:
        raise ParseError(f"unparseable timestamp: {s[:40]!r}") from e
    note = {"original_timestamp": s}
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
        note["timezone_assumed"] = "UTC"
    return dt.astimezone(timezone.utc), note


def parse_syslog_ts(value: str, received_at: datetime) -> tuple[datetime, dict]:
    """RFC3164 timestamps carry no year/zone: assume the receive year and UTC, and record that."""
    s = " ".join(value.split())
    try:
        dt = datetime.strptime(f"{received_at.year} {s}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        if dt > received_at + timedelta(days=1):
            dt = datetime.strptime(f"{received_at.year - 1} {s}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError as e:
        raise ParseError(f"unparseable syslog timestamp: {value[:30]!r}") from e
    return dt, {"original_timestamp": value, "timezone_assumed": "UTC", "year_assumed": dt.year}


def pick(d: dict, *names):
    lowered = {str(k).lower(): v for k, v in d.items()}
    for n in names:
        v = lowered.get(n.lower())
        if v not in (None, "", "-"):
            return v
    return None
