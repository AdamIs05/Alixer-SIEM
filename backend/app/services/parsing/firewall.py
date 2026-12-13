# Parser for firewall and network device logs written as key=value pairs.
import re
from app.services.parsing.base import Ctx, ParseError, Record, parse_iso, valid_ip

KV = re.compile(r'(\w+)=("[^"]*"|\S+)')
LEAD_TS = re.compile(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s")
DENY, ALLOW = {"deny", "drop", "block", "denied", "reject", "dropped"}, {"allow", "accept", "permit", "allowed", "pass"}


def parse(rec: Record, ctx: Ctx) -> dict:
    line = rec.raw.strip()
    kv = {k.lower(): v.strip('"') for k, v in KV.findall(line)}
    ts_raw = kv.get("timestamp") or kv.get("time") or ((m := LEAD_TS.match(line)) and m.group(1))
    action = (kv.get("action") or "").lower()
    if not ts_raw or not action:
        raise ParseError("missing timestamp or action")
    ts, tsmeta = parse_iso(ts_raw)
    if action in DENY:
        etype, sev = "firewall_deny", "low"
    elif action in ALLOW:
        etype, sev = "firewall_allow", "informational"
    else:
        raise ParseError(f"unknown firewall action {action[:20]!r}")
    meta = dict(tsmeta, action=action)
    for src, dst in (("dpt", "dest_port"), ("dport", "dest_port"), ("dst_port", "dest_port"),
                     ("spt", "src_port"), ("sport", "src_port"), ("src_port", "src_port")):
        if src in kv and kv[src].isdigit():
            meta[dst] = int(kv[src])
    for k in ("proto", "protocol", "interface", "bytes", "policy"):
        if k in kv:
            meta["protocol" if k == "proto" else k] = int(kv[k]) if k == "bytes" and kv[k].isdigit() else kv[k]
    msg = f"{action.upper()} {kv.get('proto', '')} {kv.get('src') or kv.get('srcip') or '?'} -> {kv.get('dst') or kv.get('dstip') or '?'}:{meta.get('dest_port', '?')}"
    return dict(timestamp=ts, hostname=kv.get("host") or kv.get("devname"), category="network", event_type=etype,
                severity=sev, source_ip=valid_ip(kv.get("src") or kv.get("srcip") or kv.get("src_ip")),
                destination_ip=valid_ip(kv.get("dst") or kv.get("dstip") or kv.get("dst_ip")),
                application=kv.get("devname") or "firewall", message=" ".join(msg.split()), metadata=meta)
