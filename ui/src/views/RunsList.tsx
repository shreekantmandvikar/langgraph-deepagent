import { useEffect, useState } from "react";
import { api, type Run } from "../api";
import { ago, Status } from "./common";

export function RunsList() {
  const [runs, setRuns] = useState<Run[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let alive = true;
    const load = () => api.runs().then((r) => alive && setRuns(r)).catch((e) => setError(String(e)));
    load();
    const t = setInterval(load, 3000); // several runs can be live at once
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);
  if (error) return <p className="error">{error}</p>;
  if (!runs) return <p className="muted">Loading…</p>;
  return (
    <section>
      <div className="row between">
        <h1>Runs</h1>
        <a className="button" href="#/new">New run</a>
      </div>
      {runs.length === 0 ? (
        <p className="muted">No runs yet. Register a target and start one.</p>
      ) : (
        <table className="table">
          <thead>
            <tr><th>Run</th><th>Target</th><th>Vectors</th><th>Status</th><th>Started</th></tr>
          </thead>
          <tbody>
            {runs.map((r) => (
              <tr key={r.run_id} onClick={() => (window.location.hash = `#/runs/${r.run_id}`)}>
                <td className="mono">{r.run_id}</td>
                <td>{r.target}</td>
                <td className="muted">{Array.isArray(r.meta?.config?.vectors) ? r.meta.config.vectors.join(", ") : "all"}</td>
                <td><Status s={r.status} /></td>
                <td className="muted">{ago(r.created_ts)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
