# Detection rules and data prerequisites
<!-- this is made by Adam Iskandar @adamiiskandr -->
| Rule | Fires when | Needs |
|---|---|---|
| ALX-001 | >=5 SSH failures / 5 min per source_ip+host | sshd auth logs |
| ALX-002 | >=5 failures then a success, same source_ip+host, 10 min | sshd or Windows 4624/4625 with IP |
| ALX-003 | >=10 SSH failures / 5 min | sshd auth logs |
| ALX-005 | Windows 4625 SubStatus 0xC0000072 | SubStatus field |
| ALX-006 | >=10 Windows 4625 / 5 min | audit logon failures |
| ALX-007 | sudo/su to a root shell | sudo COMMAND= log lines |
| ALX-008 | 4104 script block with encoded/download/hidden indicators | PowerShell Operational log |
| ALX-009 | >=15 distinct dest ports denied / 60 s per source | firewall logs with dpt |
| ALX-010 | any event whose source/destination IP is flagged (AbuseIPDB ≥75 confidence, VirusTotal ≥3 malicious engines, or a local indicator) | a flagged indicator (Threat Intel page) + events carrying IPs |
| ALX-011 | >=50 firewall denies / 5 min per source | firewall logs |
| ALX-012 | Defender 1116/1117 or `malware_detected` | endpoint events |
| ALX-014 | member added to an admin group | Windows 4728/4732/4756 or usermod logs |
| ALX-015 | >=5 distinct usernames failing from one IP / 10 min | usernames + IPs |
| ALX-004, 013 | unavailable in v1.0 | per-user IP baseline / traffic baseline |

Thresholds are tunable via `PATCH /api/v1/rules/{id}` (validated, versioned, audited) and testable with `POST /api/v1/rules/{id}/test` (dry run).
