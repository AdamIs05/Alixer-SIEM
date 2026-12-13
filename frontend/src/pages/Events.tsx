// Event explorer: search filters, paging, export links, and side-by-side normalized and raw views.
import { useEffect, useState } from "react";
import { get, qs } from "../services/api";
import { Card, Empty, Err, Sev, fmt } from "../components/ui";

const FIELDS = ["source_ip", "destination_ip", "username", "hostname", "event_type", "category", "severity", "q"];
export default function Events({ params }: { params: URLSearchParams }) {
  const [f, setF] = useState<Record<string, string>>(() => Object.fromEntries(FIELDS.map(k => [k, params.get(k) ?? ""])));
  const [since, setSince] = useState(params.get("since") ?? ""); const [until, setUntil] = useState(params.get("until") ?? "");
  const [page, setPage] = useState(0); const [data, setData] = useState<any>(null); const [sel, setSel] = useState<any>(null); const [err, setErr] = useState("");
  const LIMIT = 50;
  const query = () => ({ ...f, since: since && new Date(since).toISOString(), until: until && new Date(until).toISOString(), limit: LIMIT, offset: page * LIMIT });
  const load = () => get("/events" + qs(query())).then(d => { setData(d); setErr(""); }).catch(e => setErr(e.message));
  useEffect(() => { load(); }, [page]);
  useEffect(() => { if (!import.meta.env.VITE_DEMO || page !== 0) return; const t = setInterval(load, 2500); return () => clearInterval(t); }, [page]);
  const open = (id: string) => get("/events/" + id).then(setSel).catch(e => setErr(e.message));
  return (<>
    <h1>Event Explorer</h1>
    <Card><form className="row" onSubmit={e => { e.preventDefault(); setPage(0); load(); }}>
      {FIELDS.map(k => <input key={k} placeholder={k} value={f[k]} onChange={e => setF({ ...f, [k]: e.target.value })} aria-label={k} />)}
      <label className="muted">From <input type="datetime-local" value={since} onChange={e => setSince(e.target.value)} /></label>
      <label className="muted">To <input type="datetime-local" value={until} onChange={e => setUntil(e.target.value)} /></label>
      <button>Search</button>
      <a href={"/api/v1/events/export" + qs({ ...query(), format: "csv", limit: 1000, offset: "" })}>Export CSV</a>
      <a href={"/api/v1/events/export" + qs({ ...query(), format: "json", limit: 1000, offset: "" })}>Export JSON</a></form>
      <p className="muted">Default range is the last 24 hours (max 31 days). Times in UTC.</p></Card>
    <Err e={err} />
    {data && <Card>{data.items.length ? <>
      <table><thead><tr><th>Time</th><th>Sev</th><th>Type</th><th>Host</th><th>User</th><th>Source IP</th><th>Dest IP</th><th>Message</th></tr></thead><tbody>
        {data.items.map((e: any) => <tr className="click" key={e.id} onClick={() => open(e.id)}><td>{fmt(e.timestamp)}</td><td><Sev s={e.severity} /></td><td>{e.event_type}</td><td>{e.hostname}</td><td>{e.username}</td><td>{e.source_ip}</td><td>{e.destination_ip}</td><td>{e.message.slice(0, 80)}</td></tr>)}</tbody></table>
      <div className="row" style={{ marginTop: 8 }}><button className="sec" disabled={page === 0} onClick={() => setPage(page - 1)}>Prev</button>
        <span className="muted">{page * LIMIT + 1}–{Math.min((page + 1) * LIMIT, data.total)} of {data.total}</span>
        <button className="sec" disabled={(page + 1) * LIMIT >= data.total} onClick={() => setPage(page + 1)}>Next</button></div></> : <Empty>No events match.</Empty>}</Card>}
    {sel && <Card title="Event detail"><div className="split">
      <div><h3>Normalized</h3><pre>{JSON.stringify({ ...sel, raw_log: undefined, alerts: undefined }, null, 2)}</pre></div>
      <div><h3>Raw log (original)</h3><pre>{sel.raw_log}</pre>
        <h3 style={{ marginTop: 8 }}>Linked alerts</h3>{sel.alerts.length ? sel.alerts.map((a: any) => <div key={a.id}><Sev s={a.severity} /> <a href={`#/alerts/${a.id}`}>{a.title}</a></div>) : <Empty>None</Empty>}</div></div>
      <button className="sec" onClick={() => setSel(null)}>Close</button></Card>}
  </>);
}
