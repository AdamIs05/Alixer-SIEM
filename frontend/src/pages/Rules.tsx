// Detection rule list with enable or disable, dry-run test and rule details.
import { useEffect, useState } from "react";
import { get, patch, post, User } from "../services/api";
import { Card, Err, Sev } from "../components/ui";

export default function Rules({ me }: { me: User }) {
  const [rules, setRules] = useState<any[]>([]); const [err, setErr] = useState(""); const [res, setRes] = useState<Record<string, string>>({}); const [open, setOpen] = useState("");
  const load = () => get("/rules").then(setRules).catch(e => setErr(e.message)); useEffect(() => { load(); }, []);
  const toggle = (r: any) => patch("/rules/" + r.rule_id, { enabled: !r.enabled }).then(() => { setErr(""); load(); }).catch(e => setErr(e.message));
  const test = (r: any) => { const until = new Date(), since = new Date(Date.now() - 7 * 864e5);
    post(`/rules/${r.rule_id}/test`, { since: since.toISOString(), until: until.toISOString() }).then(x => setRes({ ...res, [r.rule_id]: `Dry run (last 7 days): ${x.would_create_or_update} alert(s) would be created/updated` })).catch(e => setErr(e.message)); };
  return (<><h1>Detection Rules</h1><Err e={err} />
    <Card><table><thead><tr><th>ID</th><th>Name</th><th>Severity</th><th>Ver</th><th>State</th><th></th></tr></thead><tbody>
      {rules.map(r => <><tr key={r.rule_id}><td>{r.rule_id}</td><td><button className="linkbtn" aria-expanded={open === r.rule_id} onClick={() => setOpen(open === r.rule_id ? "" : r.rule_id)}>{r.name}</button></td><td><Sev s={r.severity} /></td><td>{r.version}</td>
        <td>{!r.available ? "⛔ unavailable" : r.enabled ? "✔ enabled" : "○ disabled"}</td>
        <td className="row">{me.role === "administrator" && r.available && <button className="sec" onClick={() => toggle(r)}>{r.enabled ? "Disable" : "Enable"}</button>}
          {r.available && me.role !== "viewer" && <button className="sec" onClick={() => test(r)}>Test</button>}</td></tr>
        {(open === r.rule_id || res[r.rule_id]) && <tr key={r.rule_id + "d"}><td colSpan={6}>{res[r.rule_id] && <div className="ok">{res[r.rule_id]}</div>}
          {open === r.rule_id && <><p>{r.description}</p><p className="muted">Data prerequisites: {r.prerequisites}</p>{r.unavailable_reason && <p className="err">{r.unavailable_reason}</p>}<pre>{JSON.stringify(r.definition, null, 2)}</pre></>}</td></tr>}</>)}</tbody></table></Card></>);
}
