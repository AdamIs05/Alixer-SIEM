"""Built-in rules. 'prerequisites' documents what log data each rule needs: a rule cannot detect
an event type the source does not provide. Rules with kind 'pending' need baseline/config or later phases."""
FAIL_SSH, OK_SSH = ["ssh_login_failed"], ["ssh_login_success"]
FAIL_ANY, OK_ANY = ["ssh_login_failed", "win_logon_failed"], ["ssh_login_success", "win_logon_success"]


def thr(types, count, window, group, sup=600, distinct=None, require=None):
    d = {"kind": "threshold", "match": {"event_type": types}, "group_by": group,
         "threshold": {"count": count, "window_seconds": window}, "suppression_seconds": sup}
    if distinct:
        d["threshold"]["distinct"] = distinct
    if require:
        d["require_fields"] = require
    return d


RULES = [
    ("ALX-001", "Multiple failed SSH logins", "Repeated SSH authentication failures from one source to one host.", "high",
     thr(FAIL_SSH, 5, 300, ["source_ip", "hostname"]), "Linux auth logs (sshd) with source IPs.", True),
    ("ALX-002", "Successful login after repeated failures",
     "A successful login from the same source IP and host shortly after repeated failures. Temporal proximity only; does not prove compromise.",
     "high", {"kind": "sequence", "failure_types": FAIL_ANY, "success_types": OK_ANY, "group_by": ["source_ip", "hostname"],
              "threshold": {"count": 5, "window_seconds": 600}, "suppression_seconds": 900, "require_fields": ["source_ip"]},
     "Linux sshd auth logs or Windows 4624/4625 with IpAddress.", True),
    ("ALX-003", "SSH brute-force pattern", "Ten or more SSH failures from one source to one host within five minutes.", "critical",
     thr(FAIL_SSH, 10, 300, ["source_ip", "hostname"]), "Linux auth logs (sshd) with source IPs.", True),
    ("ALX-004", "Login from unusual source IP", "Login from an IP outside a configured baseline.", "medium",
     {"kind": "pending", "reason": "Requires a configured per-user/source baseline (not available in v1.0)."},
     "Needs baseline of known source IPs per account.", False),
    ("ALX-005", "Login attempt for disabled account", "Windows logon failure with SubStatus 0xC0000072 (account disabled).", "high",
     thr(["win_logon_disabled_account"], 1, 60, ["username", "hostname"], 300), "Windows Security 4625 including SubStatus.", True),
    ("ALX-006", "Multiple Windows authentication failures", "Repeated Windows logon failures from one source to one host.", "high",
     thr(["win_logon_failed"], 10, 300, ["source_ip", "hostname"]), "Windows Security 4625 events (audit logon failures enabled).", True),
    ("ALX-007", "Privilege escalation activity", "sudo/su used to obtain a root shell.", "high",
     thr(["privilege_escalation"], 1, 60, ["username", "hostname"], 300), "Linux auth logs containing sudo COMMAND= lines.", True),
    ("ALX-008", "Suspicious PowerShell execution", "PowerShell script block containing encoded/download/hidden-window indicators.", "high",
     thr(["powershell_suspicious"], 1, 60, ["hostname", "username"], 300), "Windows PowerShell Operational 4104 with ScriptBlockText.", True),
    ("ALX-009", "Port scanning pattern", "One source denied on many distinct destination ports in a short window.", "medium",
     thr(["firewall_deny"], 15, 60, ["source_ip"], 600, distinct="metadata.dest_port", require=["source_ip"]),
     "Firewall/network logs with source IP and destination port.", True),
    ("ALX-010", "Communication with known malicious IP", "Traffic to/from an IP flagged by threat intelligence.", "critical",
     {"kind": "indicator_match", "fields": ["source_ip", "destination_ip"], "suppression_seconds": 3600,
      "threshold": {"count": 1, "window_seconds": 60}},
     "Events with source/destination IPs, plus a flagged indicator: AbuseIPDB/VirusTotal lookup result or a local indicator.", True),
    ("ALX-011", "Excessive firewall deny events", "Many firewall denies from one source in five minutes.", "medium",
     thr(["firewall_deny"], 50, 300, ["source_ip"], 600, require=["source_ip"]), "Firewall logs with deny actions.", True),
    ("ALX-012", "Malware detection event", "Endpoint protection reported malware.", "critical",
     thr(["malware_detected"], 1, 60, ["hostname"], 300), "Windows Defender 1116/1117 or JSON events of type malware_detected.", True),
    ("ALX-013", "Unusual outbound traffic", "Outbound volume outside a baseline.", "medium",
     {"kind": "pending", "reason": "Requires a configured traffic baseline (not available in v1.0)."}, "Needs byte-count baseline.", False),
    ("ALX-014", "New administrator account created", "A member was added to an administrative group.", "high",
     thr(["admin_group_member_added"], 1, 60, ["hostname", "username"], 300), "Windows 4728/4732/4756 with GroupName or Linux useradd/gpasswd logs.", True),
    ("ALX-015", "Repeated authentication failures across accounts", "One source failing against many distinct accounts.", "high",
     thr(FAIL_ANY, 5, 600, ["source_ip"], 900, distinct="username", require=["source_ip", "username"]),
     "Linux sshd or Windows 4625 events with usernames and source IPs.", True),
]


def seed_rules(db):
    from sqlalchemy import select
    from app.models import DetectionRule
    for rid, name, desc, sev, definition, prereq, enabled in RULES:
        existing = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == rid))
        if not existing:
            db.add(DetectionRule(rule_id=rid, name=name, description=desc, severity=sev, definition=definition,
                                 prerequisites=prereq, enabled=enabled))
        elif existing.definition.get("kind") == "pending" and definition.get("kind") != "pending":
            existing.definition, existing.enabled, existing.prerequisites = definition, enabled, prereq  # upgrade built-in
    db.commit()
