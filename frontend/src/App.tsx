// this is made by Adam Iskandar @adamiiskandr
// Application shell: sign-in screen, navigation and page routing based on the URL hash.
import { useEffect, useState } from "react";
import { confirmReset, login, logout, restore, User } from "./services/api";
import Dashboard from "./pages/Dashboard";
import Events from "./pages/Events";
import { AlertDetail, AlertList } from "./pages/Alerts";
import { IncidentDetail, IncidentList } from "./pages/Incidents";
import Sources from "./pages/Sources";
import Rules from "./pages/Rules";
import ThreatIntel from "./pages/ThreatIntel";
import Reports from "./pages/Reports";
import Users from "./pages/Users";
import Settings from "./pages/Settings";
import "./index.css";

const NAV = [["dashboard", "Dashboard"], ["events", "Event Explorer"], ["alerts", "Alerts"], ["incidents", "Incidents"], ["rules", "Detection Rules"], ["intel", "Threat Intel"], ["sources", "Log Sources"], ["reports", "Reports"], ["users", "User Management"], ["settings", "Settings"]];

function useHash() {
  const [h, setH] = useState(location.hash || "#/dashboard");
  useEffect(() => { const f = () => setH(location.hash || "#/dashboard"); addEventListener("hashchange", f); return () => removeEventListener("hashchange", f); }, []);
  const [path, query = ""] = h.slice(2).split("?"); const [page, id] = path.split("/");
  return { page, id, params: new URLSearchParams(query) };
}

export default function App() {
  const [user, setUser] = useState<User | null>(null); const [ready, setReady] = useState(false); const [err, setErr] = useState("");
  const { page, id, params } = useHash();
  useEffect(() => { restore().then(u => { setUser(u); setReady(true); }); }, []);
  if (!ready) return null;
  if (!user) return (<main><form className="card" style={{ maxWidth: 340, margin: "10vh auto", display: "grid", gap: 12 }} onSubmit={async e => {
      e.preventDefault(); const f = new FormData(e.currentTarget); setErr("");
      try { setUser(await login(String(f.get("u")), String(f.get("p")))); } catch (x) { setErr((x as Error).message); } }}>
    <h1 style={{ color: "var(--accent)" }}>ALIXER SIEM</h1><small className="muted">See the Threat. Understand the Risk. Take Action.</small>
    <input name="u" placeholder="Username" autoComplete="username" required /><input name="p" type="password" placeholder="Password" autoComplete="current-password" required />
    {err && <div className="err" role="alert">Error: {err}</div>}<button>Sign in</button>
    <details><summary className="muted">Have a reset token?</summary><div style={{ display: "grid", gap: 8, marginTop: 8 }}>
      <input id="rt" placeholder="Reset token" autoComplete="off" /><input id="rp" type="password" placeholder="New password (12+ chars)" autoComplete="new-password" />
      <button type="button" className="sec" onClick={() => confirmReset((document.getElementById("rt") as HTMLInputElement).value, (document.getElementById("rp") as HTMLInputElement).value)
        .then(() => setErr("Password updated. Sign in with the new password.")).catch(x => setErr((x as Error).message))}>Set new password</button></div></details></form></main>);
  return (<><nav><span className="brand">ALIXER</span>{NAV.filter(([k]) => k !== "users" || user.role === "administrator").map(([k, l]) => <a key={k} href={`#/${k}`} className={page === k ? "on" : ""}>{l}</a>)}<span className="sp" />
      <span className="muted">{user.username} ({user.role})</span><button className="sec" onClick={() => logout().then(() => setUser(null))}>Sign out</button></nav>
    <main>{page === "events" ? <Events key={location.hash} params={params} />
      : page === "alerts" ? (id ? <AlertDetail id={id} me={user} /> : <AlertList key={location.hash} params={params} />)
      : page === "incidents" ? (id ? <IncidentDetail id={id} me={user} /> : <IncidentList />)
      : page === "rules" ? <Rules me={user} /> : page === "sources" ? <Sources me={user} />
      : page === "intel" ? <ThreatIntel me={user} /> : page === "reports" ? <Reports />
      : page === "users" && user.role === "administrator" ? <Users me={user} /> : page === "settings" ? <Settings me={user} onPasswordChanged={() => setUser(null)} /> : <Dashboard />}</main></>);
}
