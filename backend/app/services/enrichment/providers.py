"""Provider adapters. Each returns (status, flagged, result). flagged is None unless status == 'ok':
a failed lookup or a missing record never implies maliciousness."""
import httpx
from app.core.config import get_settings

TIMEOUT = 10.0


def make_client() -> httpx.Client:  # tests monkeypatch this to inject a mock transport
    return httpx.Client(timeout=TIMEOUT)


def _status_from(r: httpx.Response) -> str | None:
    if r.status_code == 429:
        return "quota_exceeded"
    if r.status_code in (401, 403):
        return "auth_error"
    if r.status_code == 404:
        return "not_found"
    if r.status_code >= 400:
        return "error"
    return None


def _call(client, url, headers, params=None):
    try:
        r = client.get(url, headers=headers, params=params)
    except httpx.TimeoutException:
        return "timeout", None
    except httpx.HTTPError:
        return "error", None
    return _status_from(r) or "ok", r


def abuseipdb(client, key: str, ip: str):
    st, r = _call(client, "https://api.abuseipdb.com/api/v2/check", {"Key": key, "Accept": "application/json"},
                  {"ipAddress": ip, "maxAgeInDays": 90})
    if st != "ok":
        return st, None, {}
    try:
        d = r.json()["data"]
        score = int(d["abuseConfidenceScore"])
    except (ValueError, KeyError, TypeError):
        return "error", None, {}
    res = {"abuse_confidence_score": score, "total_reports": d.get("totalReports"), "country": d.get("countryCode"),
           "isp": d.get("isp"), "last_reported_at": d.get("lastReportedAt")}
    return "ok", score >= get_settings().ti_abuseipdb_threshold, res


def virustotal(client, key: str, ip: str):
    st, r = _call(client, f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", {"x-apikey": key})
    if st != "ok":
        return st, None, {}
    try:
        a = r.json()["data"]["attributes"]
        stats = a["last_analysis_stats"]
        mal = int(stats.get("malicious", 0))
    except (ValueError, KeyError, TypeError):
        return "error", None, {}
    res = {"malicious": mal, "suspicious": int(stats.get("suspicious", 0)), "harmless": int(stats.get("harmless", 0)),
           "undetected": int(stats.get("undetected", 0)), "reputation": a.get("reputation"),
           "country": a.get("country"), "as_owner": a.get("as_owner")}
    return "ok", mal >= get_settings().ti_virustotal_threshold, res


ADAPTERS = {"abuseipdb": abuseipdb, "virustotal": virustotal}
