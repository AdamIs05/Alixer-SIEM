// this is made by Adam Iskandar @adamiiskandr
// Threat intelligence page: provider keys, IP lookup, local indicators and lookup history.
import { useEffect, useState } from "react";
import { del, get, post, put, User } from "../services/api";
import { Card, Empty, Err, fmt } from "../components/ui";

const verdict = (r: any) => (r.flagged === true ? "⚠ Flagged" : r.flagged === false ? "Not flagged" : "Unknown (no verdict)");

export default function ThreatIntel({ me }: { me: User }) {
  const [prov, setProv] = useState<any[]>([]); const [keys, setKeys] = useState<Record<string, string>>({});
  const [ind, setInd] = useState(""); const [force, setForce] = useState(false); const [res, setRes] = useState<any[] | null>(null);
  const [local, setLocal] = useState<any[]>([]); const [hist, setHist] = useState<any>(null); const [note, setNote] = useState(""); const [li, setLi] = useState("");
  const [err, setErr] = useState(""); const [msg, setMsg] = useState("");
  const admin = me.role === "administrator", triage = me.role !== "viewer", curator = admin || me.role === "soc_manager";
  const load = () => { get("/threat-intel/providers").then(setProv); get("/threat-intel/indicators").then(setLocal); get("/threat-intel/history?limit=25").then(setHist); };
  useEffect(() => { load(); }, []);
  const wrap = (p: Promise<any>, ok = "") => p.then(() => { setErr(""); setMsg(ok); load(); }).catch(e => { setMsg(""); setErr(e.message); });
  return (<><h1>Threat Intelligence</h1><Err e={err} />{msg && <div className="ok">{msg}</div>}
    <p className="muted">Provider scores are external context, not ground truth. A failed lookup or a missing record never implies an IP is safe or malicious. Private/reserved addresses are never sent to providers.</p>
    <Card title="Providers">{prov.map(p => <div className="row" key={p.provider}>
      <b style={{ width: 110 }}>{p.provider}</b><span>{p.configured ? "✔ key configured" : "○ not configured"}</span>
      {p.last_test_status && <span className="muted">last test: {p.last_test_status} ({fmt(p.last_test_at)})</span>}
      {admin && <><input type="password" placeholder="API key (stored encrypted, never shown again)" autoComplete="off" value={keys[p.provider] ?? ""} onChange={e => setKeys({ ...keys, [p.provider]: e.target.value })} />
        <button onClick={() => wrap(put(`/threat-intel/providers/${p.provider}`, { api_key: keys[p.provider] }).then(() => setKeys({ ...keys, [p.provider]: "" })), "Key saved")}>Save</button>
        {p.configured && <><button className="sec" onClick={() => wrap(post(`/threat-intel/providers/${p.provider}/test`).then(r => setMsg(`Test: ${r.status}`)))}>Test</button>
          <button className="sec" onClick={() => wrap(del(`/threat-intel/providers/${p.provider}`), "Key removed")}>Remove</button></>}</>}</div>)}</Card>
    {triage && <Card title="Look up an IP address"><form className="row" onSubmit={e => { e.preventDefault(); post("/threat-intel/lookup", { indicator: ind, force }).then(r => { setRes(r.results); setErr(""); load(); }).catch(x => setErr(x.message)); }}>
      <input value={ind} onChange={e => setInd(e.target.value)} placeholder="e.g. 198.51.100.7" required /><label><input type="checkbox" checked={force} onChange={e => setForce(e.target.checked)} /> bypass cache</label><button>Look up</button></form>
      {res && <table><thead><tr><th>Provider</th><th>Status</th><th>Verdict</th><th>Detail</th></tr></thead><tbody>{res.map((r, i) => <tr key={i}><td>{r.provider}</td><td>{r.status}{r.cached ? " (cached)" : ""}</td><td>{verdict(r)}</td><td><pre>{JSON.stringify(r.result ?? r.note ?? {}, null, 1)}</pre></td></tr>)}</tbody></table>}</Card>}
    <Card title="Local indicators (manually curated; matched by rule ALX-010)">
      {curator && <form className="row" onSubmit={e => { e.preventDefault(); wrap(post("/threat-intel/indicators", { indicator: li, note }).then(() => { setLi(""); setNote(""); }), "Indicator added; ALX-010 re-evaluated"); }}>
        <input value={li} onChange={e => setLi(e.target.value)} placeholder="IP address" required /><input style={{ flex: 1 }} value={note} onChange={e => setNote(e.target.value)} placeholder="Note / source" /><button>Add</button></form>}
      {local.length ? <table><tbody>{local.map(l => <tr key={l.id}><td>{l.indicator}</td><td>{l.note}</td><td className="muted">{fmt(l.checked_at)}</td><td>{curator && <button className="sec" onClick={() => wrap(del(`/threat-intel/indicators/${l.id}`), "Removed")}>Remove</button>}</td></tr>)}</tbody></table> : <Empty>No local indicators.</Empty>}</Card>
    <Card title="Enrichment history">{hist?.items.length ? <table><thead><tr><th>Checked</th><th>Indicator</th><th>Provider</th><th>Status</th><th>Verdict</th></tr></thead><tbody>
      {hist.items.map((h: any) => <tr key={h.id}><td>{fmt(h.checked_at)}</td><td>{h.indicator}</td><td>{h.provider}</td><td>{h.status}</td><td>{verdict(h)}</td></tr>)}</tbody></table> : <Empty>No lookups yet.</Empty>}</Card></>);
}
