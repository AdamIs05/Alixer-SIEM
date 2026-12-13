// this is made by Adam Iskandar @adamiiskandr
// Report builder with an on-screen preview and download links.
import { useEffect, useState } from "react";
import { get, qs } from "../services/api";
import { Card, Empty, Err, fmt } from "../components/ui";

const TYPES: [string, string][] = [["summary", "Security summary (daily/weekly/monthly)"], ["top_threat_sources", "Top threat sources"], ["authentication", "Authentication report"],
  ["critical_alerts", "Critical alert report"], ["incident", "Incident report"], ["source_health", "Log source health"]];

export default function Reports() {
  const [type, setType] = useState("summary"); const [period, setPeriod] = useState("daily"); const [since, setSince] = useState(""); const [until, setUntil] = useState("");
  const [incidents, setIncidents] = useState<any[]>([]); const [iid, setIid] = useState(""); const [rep, setRep] = useState<any>(null); const [err, setErr] = useState("");
  useEffect(() => { get("/incidents?limit=100").then(d => setIncidents(d.items)); }, []);
  const params = (format: string, dl = false) => ({ type, format, ...(period === "custom" ? { since: since && new Date(since).toISOString(), until: until && new Date(until).toISOString() } : { period }), incident_id: type === "incident" ? iid : "", download: dl ? "true" : "" });
  const preview = () => get("/reports" + qs(params("json"))).then(r => { setRep(r); setErr(""); }).catch(e => { setRep(null); setErr(e.message); });
  return (<><h1>Reports</h1><Err e={err} />
    <Card><div className="row">
      <select value={type} onChange={e => setType(e.target.value)} aria-label="Report type">{TYPES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
      {type === "incident" ? <select value={iid} onChange={e => setIid(e.target.value)}><option value="">Select incident…</option>{incidents.map(i => <option key={i.id} value={i.id}>{i.title}</option>)}</select>
        : <><select value={period} onChange={e => setPeriod(e.target.value)} aria-label="Period"><option value="daily">Last 24 hours</option><option value="weekly">Last 7 days</option><option value="monthly">Last 30 days</option><option value="custom">Custom…</option></select>
          {period === "custom" && <><input type="datetime-local" value={since} onChange={e => setSince(e.target.value)} /><input type="datetime-local" value={until} onChange={e => setUntil(e.target.value)} /></>}</>}
      <button onClick={preview}>Preview</button>
      {["pdf", "csv", "json"].map(f => <a key={f} href={"/api/v1/reports" + qs(params(f, true))}>Download {f.toUpperCase()}</a>)}</div>
      <p className="muted">All report times are UTC. Downloads are audited and size-limited.</p></Card>
    {rep && <Card title={rep.title}>
      <p className="muted">Generated {fmt(rep.generated_at)} · Period {fmt(rep.period.since)} → {fmt(rep.period.until)} ({rep.period.label}) · Timezone: UTC</p>
      {rep.contains_simulated_data && <div className="banner">⚠ This report includes SIMULATED data ({rep.simulated_event_count} events).</div>}
      <table><tbody>{Object.entries(rep.summary).map(([k, v]) => <tr key={k}><th>{k.replace(/_/g, " ")}</th><td>{String(v)}</td></tr>)}</tbody></table>
      {rep.sections.map((s: any, i: number) => <div key={i} style={{ marginTop: 12 }}><h3>{s.heading}</h3>
        {s.rows.length ? <table><thead><tr>{s.columns.map((c: string) => <th key={c}>{c}</th>)}</tr></thead><tbody>{s.rows.slice(0, 100).map((r: any[], j: number) => <tr key={j}>{r.map((c, k) => <td key={k}>{String(c).slice(0, 160)}</td>)}</tr>)}</tbody></table> : <Empty>No data for this period.</Empty>}</div>)}</Card>}</>);
}
