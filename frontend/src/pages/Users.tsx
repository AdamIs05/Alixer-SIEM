// User management page: create users, change roles, disable accounts and issue reset tokens.
import { useEffect, useState } from "react";
import { get, patch, post, User } from "../services/api";
import { Card, Err } from "../components/ui";

const ROLES = ["administrator", "soc_manager", "soc_analyst", "viewer"];
export default function Users({ me }: { me: User }) {
  const [rows, setRows] = useState<any[]>([]); const [err, setErr] = useState(""); const [tok, setTok] = useState("");
  const [f, setF] = useState({ username: "", email: "", password: "", role: "soc_analyst" });
  const load = () => get("/users?limit=200").then(setRows).catch(e => setErr(e.message)); useEffect(() => { load(); }, []);
  const run = (p: Promise<any>) => p.then(() => { setErr(""); load(); }).catch(e => setErr(e.message));
  return (<><h1>User Management</h1><Err e={err} />
    {tok && <div className="banner">One-time reset token (shown once, valid 30 min): <code>{tok}</code> — give it to the user; they redeem it from the sign-in screen.</div>}
    <Card><table><thead><tr><th>User</th><th>Email</th><th>Role</th><th>Status</th><th></th></tr></thead><tbody>
      {rows.map(u => <tr key={u.id}><td>{u.username}</td><td>{u.email}</td>
        <td><select value={u.role} disabled={u.id === me.id} onChange={e => run(patch("/users/" + u.id, { role: e.target.value }))}>{ROLES.map(r => <option key={r}>{r}</option>)}</select></td>
        <td>{u.status}</td><td className="row">
          {u.id !== me.id && <button className="sec" onClick={() => run(patch("/users/" + u.id, { status: u.status === "active" ? "disabled" : "active" }))}>{u.status === "active" ? "Disable" : "Enable"}</button>}
          <button className="sec" onClick={() => post(`/users/${u.id}/reset-token`).then(r => setTok(r.token)).catch(e => setErr(e.message))}>Issue reset token</button></td></tr>)}</tbody></table></Card>
    <Card title="Create user"><form className="row" onSubmit={e => { e.preventDefault(); run(post("/users", f).then(() => setF({ ...f, username: "", email: "", password: "" }))); }}>
      <input placeholder="Username" value={f.username} onChange={e => setF({ ...f, username: e.target.value })} required />
      <input type="email" placeholder="Email" value={f.email} onChange={e => setF({ ...f, email: e.target.value })} required />
      <input type="password" placeholder="Password (12+ chars)" autoComplete="new-password" value={f.password} onChange={e => setF({ ...f, password: e.target.value })} required />
      <select value={f.role} onChange={e => setF({ ...f, role: e.target.value })}>{ROLES.map(r => <option key={r}>{r}</option>)}</select><button>Create</button></form></Card></>);
}
