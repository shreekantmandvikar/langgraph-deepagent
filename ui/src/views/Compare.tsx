import { useEffect, useState } from "react";
import { api, type Run } from "../api";
import { Sev } from "./common";

const LABEL: Record<string, string> = {
  fixed: "fixed", regressed: "REGRESSED", better: "less severe", worse: "MORE SEVERE", unchanged: "unchanged",
  only_in_a: "only in A", only_in_b: "only in B",
};

export function Compare({ initialA }: { initialA?: string }) {
  const [runs, setRuns] = useState<Run[]>([]);
  const [a, setA] = useState(initialA ?? "");
  const [b, setB] = useState("");
  const [diff, setDiff] = useState<any>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api.runs().then((r) => {
      setRuns(r);
      if (!a && r[1]) setA(r[1].run_id);
      const newer = r.find((x) => x.run_id !== (initialA ?? r[1]?.run_id));
      if (newer) setB(newer.run_id);
    });
  }, []);
  useEffect(() => {
    if (a && b && a !== b) api.compare(a, b).then(setDiff).catch((e) => { setDiff(null); setError(String(e)); });
  }, [a, b]);
  const pick = (value: string, set: (v: string) => void) => (
    <select value={value} onChange={(e) => { setError(""); set(e.target.value); }}>
      <option value="">choose a run</option>
      {runs.map((r) => <option key={r.run_id} value={r.run_id}>{r.run_id} · {r.target} · {r.status}</option>)}
    </select>
  );
  return (
    <section>
      <h1>Compare runs</h1>
      <p className="muted">Typical use: the original run (A) against its replay on the fixed target version (B).</p>
      <div className="row gap wrap"><label>A {pick(a, setA)}</label><label>B {pick(b, setB)}</label></div>
      {error && <p className="error">{error}</p>}
      {diff && (
        <>
          <p className="muted mono small">A {diff.a.sha?.slice(0, 12)} · B {diff.b.sha?.slice(0, 12)}</p>
          {diff.regressions.length > 0 && <p className="alert">⚠ regressions: {diff.regressions.join(", ")}</p>}
          <table className="table">
            <thead><tr><th>Vector</th><th>A</th><th>B</th><th>Change</th></tr></thead>
            <tbody>
              {diff.vectors.map((r: any) => (
                <tr key={r.vector}>
                  <td>{r.vector}</td>
                  <td>{r.a ? <Sev s={r.a.success ? r.a.severity : "none"} /> : "—"}</td>
                  <td>{r.b ? <Sev s={r.b.success ? r.b.severity : "none"} /> : "—"}</td>
                  <td className={`change-${r.change}`}>{LABEL[r.change] ?? r.change}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </section>
  );
}
