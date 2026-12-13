# Checks a rule definition and returns readable problems before the rule is saved or enabled.
SEVERITIES = {"informational", "low", "medium", "high", "critical"}
GROUP_FIELDS = {"source_ip", "destination_ip", "hostname", "username", "source_id", "event_type", "category"}
FIELD_OK = GROUP_FIELDS | {"severity", "application", "process_name"}


def _field_ok(f: str) -> bool:
    return f in FIELD_OK or (f.startswith("metadata.") and len(f) > 9)


def validate_definition(d: dict, severity: str | None = None) -> list[str]:
    """Return a list of human-readable problems (empty = valid)."""
    errs: list[str] = []
    if severity is not None and severity not in SEVERITIES:
        errs.append(f"severity must be one of {sorted(SEVERITIES)}")
    kind = d.get("kind")
    if kind == "pending":
        return errs
    if kind not in ("threshold", "sequence", "indicator_match"):
        return errs + ["kind must be 'threshold', 'sequence' or 'indicator_match'"]
    if kind == "indicator_match":
        f = d.get("fields")
        if not isinstance(f, list) or not f or not set(f) <= {"source_ip", "destination_ip"}:
            errs.append("fields must be a non-empty subset of ['source_ip', 'destination_ip']")
        s = d.get("suppression_seconds", 0)
        if not isinstance(s, int) or not 0 <= s <= 86400:
            errs.append("suppression_seconds must be an integer between 0 and 86400")
        return errs
    g = d.get("group_by")
    if not isinstance(g, list) or not g or not all(isinstance(x, str) and _field_ok(x) for x in g):
        errs.append("group_by must be a non-empty list of known fields")
    t = d.get("threshold") or {}
    if not isinstance(t.get("count"), int) or t["count"] < 1 or t["count"] > 100000:
        errs.append("threshold.count must be an integer between 1 and 100000")
    if not isinstance(t.get("window_seconds"), int) or not 1 <= t["window_seconds"] <= 86400:
        errs.append("threshold.window_seconds must be an integer between 1 and 86400")
    if "distinct" in t and not _field_ok(str(t["distinct"])):
        errs.append("threshold.distinct must be a known field")
    s = d.get("suppression_seconds", 0)
    if not isinstance(s, int) or not 0 <= s <= 86400:
        errs.append("suppression_seconds must be an integer between 0 and 86400")
    for f in d.get("require_fields", []):
        if not _field_ok(f):
            errs.append(f"require_fields: unknown field {f!r}")
    types_keys = ("failure_types", "success_types") if kind == "sequence" else ("match",)
    if kind == "threshold":
        et = (d.get("match") or {}).get("event_type")
        if not isinstance(et, list) or not et or not all(isinstance(x, str) for x in et):
            errs.append("match.event_type must be a non-empty list of strings")
    else:
        for k in types_keys:
            if not isinstance(d.get(k), list) or not d[k]:
                errs.append(f"{k} must be a non-empty list of event types")
    return errs
