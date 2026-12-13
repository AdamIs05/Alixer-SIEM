// Small shared interface pieces: severity badge, card, time formatting and error text.
import { ReactNode } from "react";
export const SEV_ICON: Record<string, string> = { critical: "▲▲", high: "▲", medium: "●", low: "▼", informational: "○" };
export const SEV_COLOR: Record<string, string> = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#3b82f6", informational: "#94a3b8" };
export const Sev = ({ s }: { s: string }) => <span className={`badge sev-${s}`}>{SEV_ICON[s] ?? ""} {s}</span>;
export const Card = ({ title, children }: { title?: string; children: ReactNode }) => <div className="card">{title && <h2>{title}</h2>}{children}</div>;
export const fmt = (iso?: string | null) => (iso ? new Date(iso).toISOString().replace("T", " ").slice(0, 19) + " UTC" : "—");
export const Err = ({ e }: { e: string }) => (e ? <div className="err" role="alert">Error: {e}</div> : null);
export const Empty = ({ children }: { children: ReactNode }) => <p className="muted">{children}</p>;
