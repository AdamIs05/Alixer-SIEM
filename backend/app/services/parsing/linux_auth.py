# Parser for Linux authentication logs: SSH logins, sudo use, and account or group changes.
import re
from app.services.parsing.base import Ctx, ParseError, Record, parse_iso, parse_syslog_ts, valid_ip

HDR = re.compile(r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>\w{3}\s+\d{1,2}\s\d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\S+)\s+"
                 r"(?P<host>\S+)\s+(?P<proc>[\w./-]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")
FAILED = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<u>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
ACCEPTED = re.compile(r"Accepted (?P<method>\w[\w-]*) for (?P<u>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
INVALID = re.compile(r"Invalid user (?P<u>\S+) from (?P<ip>\S+)")
SUDO = re.compile(r"^\s*(?P<u>\S+)\s+:\s.*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$")
USERADD = re.compile(r"new user: name=(?P<u>[^,\s]+)")
GROUPADD = re.compile(r"add '(?P<u>[^']+)' to (?:shadow )?group '(?P<g>[^']+)'")
SHELLS = ("/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/su", "su ", "su -", "bash", "sh -i")
ADMIN_GROUPS = {"sudo", "wheel", "admin", "root"}


def parse(rec: Record, ctx: Ctx) -> dict:
    m = HDR.match(rec.raw.strip())
    if not m:
        raise ParseError("line does not match syslog/auth header format")
    ts_raw = m["ts"]
    ts, tsmeta = parse_iso(ts_raw) if ts_raw[:2].isdigit() else parse_syslog_ts(ts_raw, ctx.received_at)
    proc, msg = m["proc"], m["msg"]
    meta = {**tsmeta, **({"process_id": int(m["pid"])} if m["pid"] else {})}
    out = dict(timestamp=ts, hostname=m["host"], application=proc, process_name=proc, message=msg,
               category="system", event_type="linux_log", severity="informational", metadata=meta)

    if (x := FAILED.search(msg)):
        out.update(category="authentication", event_type="ssh_login_failed", severity="medium",
                   username=x["u"], source_ip=valid_ip(x["ip"]), metadata={**meta, "protocol": "ssh", "source_port": int(x["port"])})
    elif (x := ACCEPTED.search(msg)):
        out.update(category="authentication", event_type="ssh_login_success", severity="informational",
                   username=x["u"], source_ip=valid_ip(x["ip"]),
                   metadata={**meta, "protocol": "ssh", "auth_method": x["method"], "source_port": int(x["port"])})
    elif (x := INVALID.search(msg)):
        out.update(category="authentication", event_type="ssh_invalid_user", severity="low",
                   username=x["u"], source_ip=valid_ip(x["ip"]), metadata={**meta, "protocol": "ssh"})
    elif proc == "sudo" and (x := SUDO.match(msg)):
        cmd = x["cmd"].strip()
        escalated = x["target"] == "root" and any(cmd.startswith(s) or cmd == s.strip() for s in SHELLS)
        out.update(category="privilege", username=x["u"], event_type="privilege_escalation" if escalated else "sudo_command",
                   severity="high" if escalated else "informational",
                   metadata={**meta, "target_user": x["target"], "command": cmd})
    elif (x := USERADD.search(msg)):
        out.update(category="account", event_type="user_created", severity="low", username=x["u"])
    elif (x := GROUPADD.search(msg)):
        admin = x["g"].lower() in ADMIN_GROUPS
        out.update(category="account", event_type="admin_group_member_added" if admin else "group_member_added",
                   severity="high" if admin else "low", username=x["u"], metadata={**meta, "group": x["g"]})
    return out
