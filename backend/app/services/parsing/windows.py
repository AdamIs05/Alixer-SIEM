# Parser for Windows Security and PowerShell events exported as JSON or CSV.
import json
from app.services.parsing.base import Ctx, ParseError, Record, parse_iso, pick, valid_ip

PS_INDICATORS = ["-encodedcommand", "-enc ", "downloadstring", "invoke-expression", "iex ", "iex(",
                 "frombase64string", "-windowstyle hidden", "-w hidden", "net.webclient"]


def parse(rec: Record, ctx: Ctx) -> dict:
    d = rec.data
    if d is None:
        try:
            d = json.loads(rec.raw)
        except ValueError as e:
            raise ParseError("invalid JSON record") from e
    if not isinstance(d, dict):
        raise ParseError("record is not a JSON object")
    eid = pick(d, "EventID", "event_id")
    ts = pick(d, "TimeCreated", "timestamp", "@timestamp")
    if eid is None or ts is None:
        raise ParseError("missing EventID or timestamp")
    try:
        eid = int(eid)
    except (TypeError, ValueError) as e:
        raise ParseError("EventID is not an integer") from e
    timestamp, tsmeta = parse_iso(ts)
    user, ip = pick(d, "TargetUserName", "username", "SubjectUserName"), valid_ip(pick(d, "IpAddress", "source_ip"))
    meta = {**tsmeta, "windows_event_id": eid, "channel": pick(d, "Channel") or "Security"}
    for k in ("LogonType", "SubStatus", "Status", "GroupName", "ProcessName"):
        if (v := pick(d, k)) is not None:
            meta[k] = v
    out = dict(timestamp=timestamp, hostname=pick(d, "Computer", "hostname", "Hostname"), username=user,
               source_ip=ip, application="Windows", process_name=pick(d, "ProcessName"),
               message=str(pick(d, "Message", "message") or f"Windows event {eid}"),
               category="system", event_type="windows_event", severity="informational", metadata=meta)
    sub = str(pick(d, "SubStatus") or "").lower()
    if eid == 4625:
        disabled = sub == "0xc0000072"
        out.update(category="authentication", severity="high" if disabled else "medium",
                   event_type="win_logon_disabled_account" if disabled else "win_logon_failed")
    elif eid == 4624:
        out.update(category="authentication", event_type="win_logon_success")
    elif eid == 4672:
        out.update(category="privilege", event_type="win_special_privileges", severity="low")
    elif eid == 4720:
        out.update(category="account", event_type="user_created", severity="low")
    elif eid in (4728, 4732, 4756):
        group = str(pick(d, "GroupName") or "")
        admin = "admin" in group.lower()
        out.update(category="account", event_type="admin_group_member_added" if admin else "group_member_added",
                   severity="high" if admin else "low")
    elif eid == 4104:
        script = str(pick(d, "ScriptBlockText", "Message") or "")
        hits = [i for i in PS_INDICATORS if i in script.lower()]
        out.update(category="execution", event_type="powershell_suspicious" if hits else "powershell_script_block",
                   severity="high" if hits else "informational", message=script[:2000],
                   metadata={**meta, "channel": "PowerShell/Operational", **({"indicators": hits} if hits else {})})
    elif eid in (1116, 1117):
        out.update(category="malware", event_type="malware_detected", severity="critical", application="Windows Defender")
    return out
