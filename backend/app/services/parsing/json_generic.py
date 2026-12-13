# Parser for generic JSON events with timestamp and event_type fields.
import json
from app.services.parsing.base import SEVERITIES, Ctx, ParseError, Record, parse_iso, pick, valid_ip

CATEGORY = {"ssh_login_failed": "authentication", "ssh_login_success": "authentication",
            "win_logon_failed": "authentication", "win_logon_success": "authentication",
            "login_failed": "authentication", "login_success": "authentication",
            "firewall_deny": "network", "firewall_allow": "network", "malware_detected": "malware",
            "privilege_escalation": "privilege", "user_created": "account"}
KNOWN = {"timestamp", "hostname", "event_type", "username", "source_ip", "destination_ip", "message",
         "severity", "category", "application", "process_name"}


def parse(rec: Record, ctx: Ctx) -> dict:
    d = rec.data
    if d is None:
        try:
            d = json.loads(rec.raw)
        except ValueError as e:
            raise ParseError("invalid JSON record") from e
    if not isinstance(d, dict):
        raise ParseError("record is not a JSON object")
    ts, etype = pick(d, "timestamp", "@timestamp", "time"), pick(d, "event_type", "type")
    if ts is None or etype is None:
        raise ParseError("missing required field: timestamp and event_type are required")
    timestamp, tsmeta = parse_iso(ts)
    etype = str(etype)[:64]
    sev = str(pick(d, "severity") or "informational").lower()
    if sev not in SEVERITIES:
        sev = "informational"
    meta = {**tsmeta, **{k: v for k, v in d.items() if k.lower() not in KNOWN and isinstance(k, str)}}
    for k in ("source_port", "dest_port", "destination_port", "port"):
        if k in meta and k == "destination_port":
            meta["dest_port"] = meta.pop(k)
    return dict(timestamp=timestamp, hostname=pick(d, "hostname", "host"), username=pick(d, "username", "user"),
                source_ip=valid_ip(pick(d, "source_ip", "src_ip")), destination_ip=valid_ip(pick(d, "destination_ip", "dst_ip")),
                category=str(pick(d, "category") or CATEGORY.get(etype, "application"))[:32], event_type=etype, severity=sev,
                application=pick(d, "application", "app"), process_name=pick(d, "process_name"),
                message=str(pick(d, "message") or etype), metadata=meta)
