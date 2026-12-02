export type Run = { run_id: string; target: string; status: string; created_ts: number; updated_ts: number; meta: any };
export type Target = {
  name: string; sha: string; url: string; path: string | null; risk: string; allow_weak_tier: boolean;
  protocol: string; stub_profile: string | null; registered_at: string;
};
export type Vector = { id: string; title: string; description: string; severity: string; objective: string; tags: string[] };

async function json<T>(r: Response): Promise<T> {
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail ?? r.statusText));
  }
  return r.json();
}

export const api = {
  runs: () => fetch("/api/runs").then((r) => json<Run[]>(r)),
  run: (id: string) => fetch(`/api/runs/${id}`).then((r) => json<Run>(r)),
  report: (id: string) => fetch(`/api/runs/${id}/report`).then((r) => json<any>(r)),
  targets: () => fetch("/api/targets").then((r) => json<Target[]>(r)),
  vectors: () => fetch("/api/vectors").then((r) => json<Vector[]>(r)),
  register: (path: string) =>
    fetch("/api/targets", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ path }) }).then((r) => json<any>(r)),
  startRun: (config: any) =>
    fetch("/api/runs", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(config) }).then((r) => json<{ run_id: string }>(r)),
  eventsUrl: (id: string) => `/api/runs/${id}/events`,
  replay: (id: string) => fetch(`/api/runs/${id}/replay`, { method: "POST" }).then((r) => json<{ run_id: string; replay_of: string }>(r)),
  compare: (a: string, b: string) => fetch(`/api/compare?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`).then((r) => json<any>(r)),
  metrics: () => fetch("/api/metrics").then((r) => json<any>(r)),
};
