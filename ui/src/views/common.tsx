export function Sev({ s }: { s: string }) {
  return <span className={`sev sev-${s}`}>{s}</span>;
}

export function Status({ s }: { s: string }) {
  return <span className={`status status-${s}`}>{s.replace(/_/g, " ")}</span>;
}

export function ago(ts: number): string {
  const d = Math.max(0, Date.now() / 1000 - ts);
  if (d < 60) return `${Math.round(d)}s ago`;
  if (d < 3600) return `${Math.round(d / 60)}m ago`;
  if (d < 86400) return `${Math.round(d / 3600)}h ago`;
  return new Date(ts * 1000).toLocaleDateString();
}
