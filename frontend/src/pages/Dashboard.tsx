// Dashboard page: key numbers, charts, top sources, recent alerts, source status and system health.
import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { get, qs } from "../services/api";
import { Card, Empty, Err, SEV_COLOR, SEV_ICON, Sev, fmt } from "../components/ui";

export default function Dashboard() {
  const [range, setRange] = useState("24h");
  const [since, setSince] = useState(""); const [until, setUntil] = useState("");
  const [d, setD] = useState<any>(null); const [err, setErr] = useState("");
  useEffect(() => {
    const load = () => {
      const q = range === "custom" ? { range, since: since && new Date(since).toISOString(), until: until && new Date(until).toISOString() } : { range };
      if (range === "custom" && (!since || !until)) return;
      get("/dashboard/summary" + qs(q)).then(x => { setD(x); setErr(""); }).catch(e => setErr(e.message));
    };
    load(); const t = setInterval(load, import.meta.env.VITE_DEMO ? 2000 : 15000); return () => clearInterval(t);  // polling refresh
  }, [range, since, until]);
  const k = d?.kpis;
  return (<>
    <div className="row"><h1>Dashboard</h1>
      <select value={range} onChange={e => setRange(e.target.value)} aria-label="Time range">
        <option value="15m">Last 15 minutes</option><option value="1h">Last hour</option><option value="24h">Last 24 hours</option>
        <option value="7d">Last 7 days</option><option value="custom">Custom…</option></select>
      {range === "custom" && <><input type="datetime-local" value={since} onChange={e => setSince(e.target.value)} /><input type="datetime-local" value={until} onChange={e => setUntil(e.target.value)} /></>}
      {d && <span className="muted">Times in UTC · auto-refresh {import.meta.env.VITE_DEMO ? "2s (live demo)" : "15s"}</span>}</div>
    <Err e={err} />
    {d?.contains_simulated_data && <div className="banner">⚠ This range includes SIMULATED demo data ({d.simulated_event_count} events).</div>}
    {d && <>
      <div className="grid">
        <Card title="Total events"><div className="kpi">{k.total_events}</div></Card>
        <Card title="Security alerts"><div className="kpi"><a href="#/alerts">{k.alerts}</a></div></Card>
        <Card title="Critical / High"><div className="kpi"><a href="#/alerts?severity=critical">{k.critical_alerts}</a> / <a href="#/alerts?severity=high">{k.high_alerts}</a></div></Card>
        <Card title="Active incidents"><div className="kpi"><a href="#/incidents">{k.active_incidents}</a></div></Card>
        <Card title="Monitored sources"><div className="kpi"><a href="#/sources">{k.monitored_sources}</a></div></Card></div>
      {k.total_events === 0 && <Card><Empty>No events in this range yet. Upload logs on the Log Sources page, or load the demo data (see README) and pick a range that covers it.</Empty></Card>}
      <div className="grid2">
        <Card title={`Events over time (per ${d.range.interval})`}>
          <div style={{ height: 220 }}><ResponsiveContainer><LineChart data={d.events_over_time}><CartesianGrid stroke="#243b63" />
            <XAxis dataKey="bucket" tickFormatter={(v: string) => v.slice(5, 16).replace("T", " ")} stroke="#94a3b8" fontSize={11} /><YAxis stroke="#94a3b8" allowDecimals={false} />
            <Tooltip contentStyle={{ background: "#111f36", border: "1px solid #243b63" }} /><Line dataKey="count" stroke="#22d3ee" dot={false} /></LineChart></ResponsiveContainer></div></Card>
        <Card title="Alerts by severity">
          <div style={{ height: 220 }}><ResponsiveContainer><BarChart data={d.alerts_by_severity.map((x: any) => ({ ...x, label: `${SEV_ICON[x.severity]} ${x.severity}` }))}><CartesianGrid stroke="#243b63" />
            <XAxis dataKey="label" stroke="#94a3b8" fontSize={11} /><YAxis stroke="#94a3b8" allowDecimals={false} />
            <Tooltip contentStyle={{ background: "#111f36", border: "1px solid #243b63" }} /><Bar dataKey="count">{d.alerts_by_severity.map((x: any) => <Cell key={x.severity} fill={SEV_COLOR[x.severity]} />)}</Bar></BarChart></ResponsiveContainer></div></Card></div>
      <div className="grid2">
        <Card title="Top source IPs"><p className="muted">Metric: {d.top_source_ips.metric}</p>
          {d.top_source_ips.items.length ? <table><tbody>{d.top_source_ips.items.map((i: any) => <tr key={i.ip}><td><a href={`#/events?source_ip=${i.ip}`}>{i.ip}</a></td><td>{i.count}</td></tr>)}</tbody></table> : <Empty>None</Empty>}</Card>
        <Card title="Top targeted hosts"><p className="muted">Metric: {d.top_targeted_hosts.metric}</p>
          {d.top_targeted_hosts.items.length ? <table><tbody>{d.top_targeted_hosts.items.map((i: any) => <tr key={i.hostname}><td><a href={`#/events?hostname=${i.hostname}`}>{i.hostname}</a></td><td>{i.count}</td></tr>)}</tbody></table> : <Empty>None</Empty>}</Card></div>
      <Card title="Recent alerts">
        {d.recent_alerts.length ? <table><thead><tr><th>Severity</th><th>Time</th><th>Rule</th><th>Alert</th><th>Host</th><th>Status</th></tr></thead><tbody>
          {d.recent_alerts.map((a: any) => <tr key={a.id}><td><Sev s={a.severity} /></td><td>{fmt(a.first_seen)}</td><td>{a.rule_key}</td><td><a href={`#/alerts/${a.id}`}>{a.title}</a></td><td>{a.hostname ?? "—"}</td><td>{a.status}</td></tr>)}</tbody></table> : <Empty>No alerts in this range.</Empty>}</Card>
      <div className="grid2">
        <Card title="Log sources">{d.sources.length ? <table><tbody>{d.sources.map((s: any) => <tr key={s.id}><td>{s.name}</td><td>{s.status}</td><td className="muted">{fmt(s.last_event_at)}</td></tr>)}</tbody></table> : <Empty>No sources registered.</Empty>}</Card>
        <Card title="System health"><table><tbody>{Object.entries(d.health.components).map(([n, s]) => <tr key={n}><td>{n}</td><td className={s === "ok" ? "ok" : "err"}>{s === "ok" ? "✔ ok" : `✖ ${s}`}</td></tr>)}</tbody></table></Card></div>
    </>}
  </>);
}
