// Alert list with filters, and the alert detail page with evidence, triage controls, notes and cached threat intelligence.
import { useEffect, useState } from "react";
import { get, patch, post, qs, User } from "../services/api";
import { Card, Empty, Err, Sev, fmt } from "../components/ui";

const STATUSES = ["new", "acknowledged", "investigating", "resolved", "false_positive"];
const SEVS = ["critical", "high", "medium", "low", "informational"];

export function AlertList({ params }: { params: URLSearchParams }) {
  const [status, setStatus] = useState(params.get("status") ?? ""); const [severity, setSeverity] = useState(params.get("severity") ?? "");
  const [data, setData] = useState<any>(null); const [err, setErr] = useState("");
  useEffect(() => { const l = () => get("/alerts" + qs({ status, severity, limit: 100 })).then(setData).catch(e => setErr(e.message)); l(); if (!import.meta.env.VITE_DEMO) return; const t = setInterval(l, 2500); return () => clearInterval(t); }, [status, severity]);
  return (<><h1>Alerts</h1>
    <div className="row"><select value={status} onChange={e => setStatus(e.target.value)} aria-label="Status"><option value="">All statuses</option>{STATUSES.map(s => <option key={s}>{s}</option>)}</select>
      <select value={severity} onChange={e => setSeverity(e.target.value)} aria-label="Severity"><option value="">All severities</option>{SEVS.map(s => <option key={s}>{s}</option>)}</select></div>
    <Err e={err} />
    <Card>{data?.items.length ? <table><thead><tr><th>Severity</th><th>Rule</th><th>Alert</th><th>Events</th><th>First seen</th><th>Last seen</th><th>Status</th><th>Assignee</th></tr></thead><tbody>
      {data.items.map((a: any) => <tr className="click" key={a.id} onClick={() => (location.hash = `#/alerts/${a.id}`)}><td><Sev s={a.severity} /></td><td>{a.rule_key}</td><td>{a.title}</td><td>{a.event_count}</td><td>{fmt(a.first_seen)}</td><td>{fmt(a.last_seen)}</td><td>{a.status}</td><td>{a.assignee ?? "—"}</td></tr>)}</tbody></table> : <Empty>No alerts match.</Empty>}</Card></>);
}

export function AlertDetail({ id, me }: { id: string; me: User }) {
  const [a, setA] = useState<any>(null); const [err, setErr] = useState(""); const [note, setNote] = useState(""); const [open, setOpen] = useState<string | null>(null);
  const canTriage = me.role !== "viewer";
  const load = () => get("/alerts/" + id).then(setA).catch(e => setErr(e.message));
  useEffect(() => { load(); }, [id]);
  const upd = (body: any) => patch("/alerts/" + id, body).then(load).catch(e => setErr(e.message));
  const toIncident = () => { const title = prompt("Incident title", a.title); if (title) post("/incidents", { title, alert_ids: [id] }).then(i => (location.hash = `#/incidents/${i.id}`)).catch(e => setErr(e.message)); };
  if (!a) return <Err e={err} />;
  const d = a.context?.definition;
  return (<>
    <p><a href="#/alerts">← Alerts</a></p><h1>{a.title}</h1><Err e={err} />
    <div className="row"><Sev s={a.severity} /><span>Rule {a.rule_key} v{a.rule_version}</span><span className="muted">{fmt(a.first_seen)} → {fmt(a.last_seen)} · {a.event_count} events</span></div>
    {canTriage && <Card title="Triage"><div className="row">
      <label>Status <select value={a.status} onChange={e => upd({ status: e.target.value })}>{STATUSES.map(s => <option key={s}>{s}</option>)}</select></label>
      <label>Severity <select value={a.severity} onChange={e => upd({ severity: e.target.value })}>{SEVS.map(s => <option key={s}>{s}</option>)}</select></label>
      <button className="sec" onClick={() => upd({ assignee_id: me.id })}>Assign to me{a.assignee ? ` (now: ${a.assignee})` : ""}</button>
      <button onClick={toIncident}>Create incident</button></div></Card>}
    <Card title="Why this alert fired"><p>{a.description}</p>
      {d && <pre>{JSON.stringify({ match: d.match ?? { failure_types: d.failure_types, success_types: d.success_types }, group_by: d.group_by, threshold: d.threshold, suppression_seconds: d.suppression_seconds, group_values: a.group_values }, null, 2)}</pre>}</Card>
    <Card title={`Evidence (${a.evidence.length}${a.evidence_truncated ? "+, truncated" : ""})`}><table><thead><tr><th>Time</th><th>Type</th><th>User</th><th>Source IP</th><th>Host</th></tr></thead><tbody>
      {a.evidence.map((e: any) => <><tr className="click" key={e.id} onClick={() => setOpen(open === e.id ? null : e.id)}><td>{fmt(e.timestamp)}</td><td>{e.event_type}</td><td>{e.username}</td><td>{e.source_ip}</td><td>{e.hostname}</td></tr>
        {open === e.id && <tr key={e.id + "r"}><td colSpan={5}><pre>{e.raw_log}</pre></td></tr>}</>)}</tbody></table></Card>
    <Card title="Threat intelligence (cached; external context, not proof)">
      {a.enrichment.length ? a.enrichment.map((r: any, i: number) => <p key={i}><b>{r.indicator}</b> · {r.provider}: {r.status}, {r.flagged === true ? "⚠ flagged" : r.flagged === false ? "not flagged" : "no verdict"} <span className="muted">({fmt(r.checked_at)})</span></p>) : <Empty>No enrichment on record.</Empty>}
      {canTriage && a.group_values.source_ip && <button className="sec" onClick={() => post("/threat-intel/lookup", { indicator: a.group_values.source_ip }).then(load).catch(e => setErr(e.message))}>Look up {a.group_values.source_ip}</button>}</Card>
    <Card title="Related alerts"><p className="muted">{a.correlation_note}</p>{a.related_alerts.length ? a.related_alerts.map((r: any) => <div key={r.id}><Sev s={r.severity} /> <a href={`#/alerts/${r.id}`}>{r.title}</a> <span className="muted">{r.rule_key}</span></div>) : <Empty>None</Empty>}</Card>
    {a.incidents.length > 0 && <Card title="Incidents">{a.incidents.map((i: any) => <div key={i.id}><a href={`#/incidents/${i.id}`}>{i.title}</a> ({i.status})</div>)}</Card>}
    <Card title="Analyst notes">{a.notes.map((n: any) => <p key={n.id}><b>{n.author}</b> <span className="muted">{fmt(n.created_at)}</span><br />{n.note}</p>)}
      {canTriage && <div className="row"><input style={{ flex: 1 }} value={note} onChange={e => setNote(e.target.value)} placeholder="Add a note" /><button onClick={() => note && post(`/alerts/${id}/notes`, { note }).then(() => { setNote(""); load(); }).catch(e => setErr(e.message))}>Add</button></div>}</Card>
  </>);
}
