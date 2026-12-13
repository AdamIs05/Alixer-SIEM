# Unit tests for each parser, including malformed input.
from datetime import datetime, timezone
import pytest
from app.services.parsing import Ctx, ParseError, Record, get_parser

CTX = Ctx(received_at=datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc))


def p(name, raw, data=None):
    return get_parser(name).fn(Record(raw=raw, data=data), CTX)


def test_linux_failed_password_matches_appendix_example():
    e = p("linux_auth", "Dec 09 10:15:21 server01 sshd[1234]: Failed password for admin from 192.168.1.50 port 45678 ssh2")
    assert (e["event_type"], e["username"], e["source_ip"], e["hostname"]) == ("ssh_login_failed", "admin", "192.168.1.50", "server01")
    assert e["timestamp"] == datetime(2026, 12, 9, 10, 15, 21, tzinfo=timezone.utc)
    assert e["metadata"]["process_id"] == 1234 and e["metadata"]["timezone_assumed"] == "UTC"


def test_linux_success_sudo_and_generic():
    assert p("linux_auth", "Dec  9 10:16:00 s1 sshd[9]: Accepted password for bob from 10.0.0.5 port 22 ssh2")["event_type"] == "ssh_login_success"
    esc = p("linux_auth", "Dec 9 10:17:00 s1 sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash")
    assert esc["event_type"] == "privilege_escalation"
    assert p("linux_auth", "Dec 9 10:17:00 s1 sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/ls")["event_type"] == "sudo_command"
    assert p("linux_auth", "Dec 9 10:18:00 s1 cron[3]: job done")["event_type"] == "linux_log"


def test_malformed_raises_parse_error():
    with pytest.raises(ParseError):
        p("linux_auth", "this is not a log line")
    with pytest.raises(ParseError):
        p("windows_json", "{not json")
    with pytest.raises(ParseError):
        p("firewall_kv", "random text")


def test_invalid_ip_not_fabricated():
    e = p("linux_auth", "Dec 9 10:15:21 s1 sshd[1]: Failed password for x from not.an.ip port 1 ssh2")
    assert e["source_ip"] is None


def test_windows_events():
    base = {"TimeCreated": "2026-12-09T10:00:00Z", "Computer": "WS01"}
    f = p("windows_json", "", {**base, "EventID": 4625, "TargetUserName": "carol", "IpAddress": "198.51.100.7"})
    assert f["event_type"] == "win_logon_failed" and f["source_ip"] == "198.51.100.7"
    assert p("windows_json", "", {**base, "EventID": 4625, "SubStatus": "0xC0000072"})["event_type"] == "win_logon_disabled_account"
    ps = p("windows_json", "", {**base, "EventID": 4104, "ScriptBlockText": "powershell -enc AAAA; IEX (New-Object Net.WebClient).DownloadString('x')"})
    assert ps["event_type"] == "powershell_suspicious"
    assert p("windows_json", "", {**base, "EventID": 4104, "ScriptBlockText": "Get-Date"})["event_type"] == "powershell_script_block"
    assert p("windows_json", "", {**base, "EventID": 4732, "GroupName": "Administrators"})["event_type"] == "admin_group_member_added"
    assert p("windows_json", "", {**base, "EventID": 1116})["event_type"] == "malware_detected"


def test_firewall_and_syslog_and_json():
    fw = p("firewall_kv", "2026-12-09T10:00:00Z host=fw1 action=deny proto=tcp src=192.0.2.9 dst=10.0.0.5 dpt=22")
    assert fw["event_type"] == "firewall_deny" and fw["metadata"]["dest_port"] == 22
    s = p("syslog_generic", "<34>Dec 09 10:00:00 mymachine su: 'su root' failed")
    assert s["metadata"]["facility"] == 4 and s["severity"] == "high"
    s5 = p("syslog_generic", "<165>1 2026-12-09T10:00:00Z host app 123 ID47 - hello")
    assert s5["message"] == "hello" and s5["metadata"]["syslog_format"] == "rfc5424"
    j = p("json_generic", "", {"timestamp": "2026-12-09T10:15:21Z", "event_type": "ssh_login_failed", "username": "admin", "source_ip": "192.168.1.50", "extra": 1})
    assert j["category"] == "authentication" and j["metadata"]["extra"] == 1
    with pytest.raises(ParseError):
        p("json_generic", "", {"event_type": "x"})  # no timestamp: never invented
