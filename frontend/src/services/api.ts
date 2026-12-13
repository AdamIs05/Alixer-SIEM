// HTTP client for the backend API: sends the session cookie and CSRF token and turns errors into readable messages.
import { demoCall } from "../demo";
let csrf = "";
export type User = { id: string; username: string; email: string; role: string; status: string };

export async function call<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  if (import.meta.env.VITE_DEMO) return demoCall(path, init) as Promise<T>;
  const isForm = init.body instanceof FormData;
  const res = await fetch(`/api/v1${path}`, {
    ...init, credentials: "include",
    headers: { ...(isForm ? {} : { "Content-Type": "application/json" }), ...(csrf ? { "X-CSRF-Token": csrf } : {}), ...init.headers },
  });
  if (!res.ok) {
    const j = await res.json().catch(() => ({}));
    const d = j.detail;
    throw new Error(Array.isArray(d) ? d.map((x: any) => x.msg ?? x).join("; ") : d ?? `Request failed (${res.status})`);
  }
  return res.status === 204 ? (undefined as T) : res.json();
}
export const get = <T = any>(p: string) => call<T>(p);
export const post = <T = any>(p: string, body?: unknown) => call<T>(p, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });
export const put = <T = any>(p: string, body: unknown) => call<T>(p, { method: "PUT", body: JSON.stringify(body) });
export const del = <T = any>(p: string) => call<T>(p, { method: "DELETE" });
export const patch = <T = any>(p: string, body: unknown) => call<T>(p, { method: "PATCH", body: JSON.stringify(body) });
export const qs = (o: Record<string, any>) => {
  const p = new URLSearchParams();
  Object.entries(o).forEach(([k, v]) => v !== "" && v != null && p.set(k, String(v)));
  const s = p.toString(); return s ? `?${s}` : "";
};
export async function login(username: string, password: string) {
  const r = await post<{ user: User; csrf_token: string }>("/auth/login", { username, password }); csrf = r.csrf_token; return r.user;
}
export async function restore() {
  try { const r = await get<{ user: User; csrf_token: string }>("/auth/session"); csrf = r.csrf_token; return r.user; } catch { return null; }
}
export const logout = () => post("/auth/logout");
export const confirmReset = (token: string, new_password: string) => post("/auth/password-reset/confirm", { token, new_password });
