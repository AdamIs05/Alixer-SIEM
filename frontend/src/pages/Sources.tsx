// Log source list, source registration, file upload and recent ingestion jobs.
import { useEffect, useState } from "react";
import { call, get, post, User } from "../services/api";
import { Card, Err, fmt } from "../components/ui";

export default function Sources({ me }: { me: User }) {
  const [src, setSrc] = useState<any[]>([]); const [jobs, setJobs] = useState<any[]>([]); const [parsers, setParsers] = useState<any[]>([]);
  const [err, setErr] = useState(""); const [msg, setMsg] = useState("");
  const [form, setForm] = useState({ name: "", source_type: "linux", method: "upload", parser: "linux_auth", hostname: "", address: "", simulated: false });
  const [up, setUp] = useState({ source_id: "", parser: "" }); const [files, setFiles] = useState<FileList | null>(null);
  const load = () => { get("/sources").then(setSrc); get("/ingest/jobs?limit=10").then(setJobs); };
  useEffect(() => { load(); get("/sources/parsers").then(setParsers); const t = setInterval(load, 4000); return () => clearInterval(t); }, []);
  const add = () => post("/sources", form).then(() => { setMsg("Source registered"); setErr(""); load(); }).catch(e => setErr(e.message));
  const upload = () => {
    if (!files?.length || !up.source_id) return setErr("Choose a source and at least one file");
    const fd = new FormData(); fd.append("source_id", up.source_id); if (up.parser) fd.append("parser", up.parser); Array.from(files).forEach(f => fd.append("files", f));
    call("/ingest/files", { method: "POST", body: fd }).then(() => { setMsg("Upload accepted; processing in the background"); setErr(""); load(); }).catch(e => setErr(e.message));
  };
  const admin = me.role === "administrator", triage = me.role !== "viewer";
  return (<><h1>Log Sources</h1><Err e={err} />{msg && <div className="ok">{msg}</div>}
    <Card><table><thead><tr><th>Name</th><th>Type</th><th>Method</th><th>Parser</th><th>Status</th><th>Last event</th><th>Accepted</th><th>Rejected</th><th>Total</th></tr></thead><tbody>
      {src.map(s => <tr key={s.id}><td>{s.name}{s.simulated && " (simulated)"}</td><td>{s.source_type}</td><td>{s.method}</td><td>{s.parser} {s.parser_version}</td><td>{s.status}</td><td>{fmt(s.last_event_at)}</td><td>{s.accepted_count}</td><td>{s.rejected_count}</td><td>{s.total_count}</td></tr>)}</tbody></table></Card>
    {admin && <Card title="Register source"><div className="row">
      <input placeholder="Name" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} />
      <select value={form.source_type} onChange={e => setForm({ ...form, source_type: e.target.value })}>{["linux", "windows", "firewall", "network", "application", "generic"].map(s => <option key={s}>{s}</option>)}</select>
      <select value={form.method} onChange={e => setForm({ ...form, method: e.target.value })}>{["upload", "rest", "syslog"].map(s => <option key={s}>{s}</option>)}</select>
      <select value={form.parser} onChange={e => setForm({ ...form, parser: e.target.value })}>{parsers.map(p => <option key={p.name}>{p.name}</option>)}</select>
      <input placeholder="Hostname" value={form.hostname} onChange={e => setForm({ ...form, hostname: e.target.value })} />
      <input placeholder="Sender IP (syslog)" value={form.address} onChange={e => setForm({ ...form, address: e.target.value })} />
      <label><input type="checkbox" checked={form.simulated} onChange={e => setForm({ ...form, simulated: e.target.checked })} /> simulated</label><button onClick={add}>Register</button></div></Card>}
    {triage && <Card title="Upload log files (.log .txt .json .jsonl .csv, max 10 MB)"><div className="row">
      <select value={up.source_id} onChange={e => setUp({ ...up, source_id: e.target.value })}><option value="">Select source…</option>{src.filter(s => s.method === "upload").map(s => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
      <select value={up.parser} onChange={e => setUp({ ...up, parser: e.target.value })}><option value="">Source default parser</option>{parsers.map(p => <option key={p.name}>{p.name}</option>)}</select>
      <input type="file" multiple onChange={e => setFiles(e.target.files)} /><button onClick={upload}>Upload</button></div></Card>}
    <Card title="Recent ingestion jobs"><table><thead><tr><th>File / method</th><th>Status</th><th>Accepted</th><th>Duplicates</th><th>Errors</th><th>Created</th></tr></thead><tbody>
      {jobs.map(j => <tr key={j.id}><td>{j.filename ?? j.method}</td><td>{j.status}</td><td>{j.accepted_count}</td><td>{j.duplicate_count}</td><td>{j.error_count}{j.error_summary ? ` — ${j.error_summary}` : ""}</td><td>{fmt(j.created_at)}</td></tr>)}</tbody></table></Card></>);
}
