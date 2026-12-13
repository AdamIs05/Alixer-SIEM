// Settings page: password change, system health, configuration, API keys, retention and the audit log.
import { useEffect, useState } from "react";
import { del, get, post, qs, User } from "../services/api";
import { Card, Empty, Err, fmt } from "../components/ui";

export default function Settings({ me, onPasswordChanged }: { me: User; onPasswordChanged: () => void }) {
  const admin = me.role === "administrator";
  const [s, setS] = useState<any>(null); const [keys, setKeys] = useState<any[]>([]); const [newKey, setNewKey] = useState(""); const [kname, setKname] = useState("");
  const [aud, setAud] = useState<any>(null); const [action, setAction] = useState(""); const [page, setPage] = useState(0); const [ret, setRet] = useState("");
  const [pw, setPw] = useState({ current_password: "", new_password: "" }); const [err, setErr] = useState("");
  const loadKeys = () => get("/api-keys").then(setKeys);
  useEffect(() => { if (admin) { get("/admin/settings").then(setS).catch(e => setErr(e.message)); loadKeys(); } }, []);
  useEffect(() => { if (admin) get("/admin/audit" + qs({ action, limit: 25, offset: page * 25 })).then(setAud).catch(e => setErr(e.message)); }, [action, page]);
  return (<><h1>Settings</h1><Err e={err} />
    <Card title="Change my password"><form className="row" onSubmit={e => { e.preventDefault(); post("/auth/change-password", pw).then(onPasswordChanged).catch(x => setErr(x.message)); }}>
      <input type="password" placeholder="Current password" autoComplete="current-password" value={pw.current_password} onChange={e => setPw({ ...pw, current_password: e.target.value })} required />
      <input type="password" placeholder="New password (12+ chars)" autoComplete="new-password" value={pw.new_password} onChange={e => setPw({ ...pw, new_password: e.target.value })} required /><button>Change</button></form>
      <p className="muted">You will be signed out everywhere after changing your password.</p></Card>
    {admin && s && <>
      <Card title="System health"><table><tbody>{Object.entries(s.health.components).map(([k, v]) => <tr key={k}><td>{k}</td><td className={v === "ok" ? "ok" : "err"}>{v === "ok" ? "✔ ok" : `✖ ${v}`}</td><td className="muted">{JSON.stringify(s.health.details[k] ?? "")}</td></tr>)}</tbody></table></Card>
      <Card title="Effective configuration (read-only; set via environment variables)"><pre>{JSON.stringify({ ...s, health: undefined }, null, 2)}</pre>
        <div className="row"><button className="sec" onClick={() => post("/admin/retention/run?dry_run=true").then(r => setRet("Dry run: " + JSON.stringify(r.result)))}>Retention dry run</button>
          <button onClick={() => confirm("Permanently apply retention policy?") && post("/admin/retention/run?dry_run=false").then(r => setRet("Applied: " + JSON.stringify(r.result)))}>Apply retention now</button></div>{ret && <p>{ret}</p>}</Card>
      <Card title="API keys (REST ingestion)">{newKey && <div className="banner">New key (shown once): <code>{newKey}</code></div>}
        <form className="row" onSubmit={e => { e.preventDefault(); post("/api-keys", { name: kname }).then(r => { setNewKey(r.api_key); setKname(""); loadKeys(); }).catch(x => setErr(x.message)); }}><input placeholder="Key name" value={kname} onChange={e => setKname(e.target.value)} required /><button>Create key</button></form>
        {keys.length ? <table><tbody>{keys.map(k => <tr key={k.id}><td>{k.name}</td><td className="muted">{k.prefix}…</td><td>{k.revoked_at ? "revoked" : "active"}</td><td className="muted">last used {fmt(k.last_used_at)}</td>
          <td>{!k.revoked_at && <button className="sec" onClick={() => post(`/api-keys/${k.id}/revoke`).then(loadKeys)}>Revoke</button>}</td></tr>)}</tbody></table> : <Empty>No keys.</Empty>}</Card>
      <Card title="Audit log"><div className="row"><select value={action} onChange={e => { setAction(e.target.value); setPage(0); }}><option value="">All actions</option>
        {["login_success", "login_failure", "user_created", "user_updated", "alert_updated", "incident_updated", "rule_updated", "api_key_created", "api_key_revoked", "report_generated", "events_exported", "ti_credential_set", "retention_run", "password_changed"].map(a => <option key={a}>{a}</option>)}</select></div>
        {aud?.items.length ? <table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Object</th><th>Detail</th></tr></thead><tbody>{aud.items.map((a: any) => <tr key={a.id}><td>{fmt(a.timestamp)}</td><td>{a.actor ?? "—"}</td><td>{a.action}</td><td>{a.object_type} {a.object_id}</td><td className="muted">{JSON.stringify(a.metadata).slice(0, 120)}</td></tr>)}</tbody></table> : <Empty>No audit records.</Empty>}
        <div className="row"><button className="sec" disabled={page === 0} onClick={() => setPage(page - 1)}>Prev</button><span className="muted">{aud ? `${aud.total} records` : ""}</span><button className="sec" disabled={!aud || (page + 1) * 25 >= aud.total} onClick={() => setPage(page + 1)}>Next</button></div></Card></>}</>);
}
