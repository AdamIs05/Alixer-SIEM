# Parser for RFC 3164 and RFC 5424 syslog messages.
import re
from app.services.parsing.base import Ctx, ParseError, Record, parse_iso, parse_syslog_ts

R5424 = re.compile(r"^<(?P<pri>\d+)>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<pid>\S+) (?P<mid>\S+) (?P<sd>-|\[.*?\])\s?(?P<msg>.*)$")
R3164 = re.compile(r"^<(?P<pri>\d+)>(?P<ts>\w{3}\s+\d{1,2}\s\d\d:\d\d:\d\d)\s(?P<host>\S+)\s(?P<app>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:?\s(?P<msg>.*)$")
SEV = {0: "high", 1: "high", 2: "high", 3: "high", 4: "medium", 5: "low", 6: "informational", 7: "informational"}


def parse(rec: Record, ctx: Ctx) -> dict:
    line = rec.raw.strip()
    if (m := R5424.match(line)):
        ts, tsmeta = parse_iso(m["ts"])
        fmt = "rfc5424"
    elif (m := R3164.match(line)):
        ts, tsmeta = parse_syslog_ts(m["ts"], ctx.received_at)
        fmt = "rfc3164"
    else:
        raise ParseError("not an RFC 3164/5424 syslog message")
    pri = int(m["pri"])
    app = None if m["app"] == "-" else m["app"]
    return dict(timestamp=ts, hostname=None if m["host"] == "-" else m["host"], category="system",
                event_type="syslog_message", severity=SEV[pri & 7], application=app, process_name=app,
                message=m["msg"], metadata={**tsmeta, "syslog_format": fmt, "facility": pri >> 3, "syslog_severity": pri & 7})
