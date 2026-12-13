// Incident list and the incident detail page with workflow controls and timeline.
import { useEffect, useState } from "react";
import { get, patch, post, User } from "../services/api";
import { Card, Empty, Err, Sev, fmt } from "../components/ui";

const STATUSES = ["open", "investigating", "contained", "resolved", "closed"];

export function IncidentList() {
  const [d, setD] = useState<any>(null); const [err, setErr] = useState("");
  useEffect(() => { get("/incidents?limit=100").then(setD).catch(e => setErr(e.message)); }, []);
  return (<><h1>Incidents</h1><Err e={err} /><Card>{d?.items.length ? <table><thead><tr><th>Severity</th><th>Title</th><th>Status</th><th>Alerts</th><th>Assignee</th><th>Opened</th></tr></thead><tbody>
    {d.items.map((i: any) => <tr className="click" key={i.id} onClick={() => (location.hash = `#/incidents/${i.id}`)}><td><Sev s={i.severity} /></td><td>{i.title}</td><td>{i.status}</td><td>{i.alert_count}</td><td>{i.assignee ?? "—"}</td><td>{fmt(i.opened_at)}</td></tr>)}</tbody></table>
    : <Empty>No incidents yet. Open an alert and choose “Create incident”.</Empty>}</Card></>);
}

export function IncidentDetail({ id, me }: { id: string; me: User }) {
  const [i, setI] = useState<any>(null); const [err, setErr] = useState(""); const [note, setNote] = useState(""); const [res, setRes] = useState("");
  const load = () => get("/incidents/" + id).then(x => { setI(x); setRes(x.resolution_notes ?? ""); }).catch(e => setErr(e.message));
  useEffect(() => { load(); }, [id]);
  const upd = (b: any) => patch("/incidents/" + id, b).then(load).catch(e => setErr(e.message));
  if (!i) return <Err e={err} />;
  const can = me.role !== "viewer";
  return (<><p><a href="#/incidents">← Incidents</a></p><h1>{i.title}</h1><Err e={err} />
    <div className="row"><Sev s={i.severity} /><span>Opened {fmt(i.opened_at)}</span>{i.closed_at && <span>Closed {fmt(i.closed_at)}</span>}<span className="muted">Affected: {i.affected_assets.join(", ") || "—"}</span></div>
    {can && <Card title="Workflow"><div className="row"><label>Status <select value={i.status} onChange={e => upd({ status: e.target.value })}>{STATUSES.map(s => <option key={s}>{s}</option>)}</select></label>
      <button className="sec" onClick={() => upd({ assignee_id: me.id })}>Assign to me{i.assignee ? ` (now: ${i.assignee})` : ""}</button></div>
      <textarea style={{ width: "100%" }} rows={2} value={res} onChange={e => setRes(e.target.value)} placeholder="Resolution notes" /><button onClick={() => upd({ resolution_notes: res })}>Save resolution notes</button></Card>}
    <Card title="Linked alerts">{i.alerts.map((a: any) => <div key={a.id}><Sev s={a.severity} /> <a href={`#/alerts/${a.id}`}>{a.title}</a></div>)}</Card>
    <Card title="Timeline">{i.timeline.map((t: any, k: number) => <p key={k}><span className="muted">{fmt(t.time)}</span> · <b>{t.type.replace("_", " ")}</b>{t.author ? ` (${t.author})` : ""}: {t.text}</p>)}
      {can && <div className="row"><input style={{ flex: 1 }} value={note} onChange={e => setNote(e.target.value)} placeholder="Add investigation note" /><button onClick={() => note && post(`/incidents/${id}/notes`, { note }).then(() => { setNote(""); load(); }).catch(e => setErr(e.message))}>Add</button></div>}</Card></>);
}
