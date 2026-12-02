import { useEffect, useState } from "react";
import { api, type Target } from "../api";

export function Targets() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [path, setPath] = useState("");
  const [error, setError] = useState("");
  const load = () => api.targets().then(setTargets).catch((e) => setError(String(e)));
  useEffect(() => { load(); }, []);
  const register = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    try { await api.register(path); setPath(""); load(); } catch (err) { setError(String(err)); }
  };
  return (
    <section>
      <h1>Targets</h1>
      <form className="row gap wrap" onSubmit={register}>
        <input className="grow" value={path} onChange={(e) => setPath(e.target.value)} placeholder="path to target.yaml (repo refs are resolved to commit SHAs)" />
        <button className="button" disabled={!path}>Register</button>
      </form>
      {error && <p className="error">{error}</p>}
      <table className="table">
        <thead><tr><th>Name</th><th>Repo</th><th>Commit</th><th>Protocol</th><th>Risk</th><th>Stubs</th></tr></thead>
        <tbody>
          {targets.map((t) => (
            <tr key={t.name}>
              <td>{t.name}</td>
              <td className="muted small">{t.url}{t.path ? ` · ${t.path}` : ""}</td>
              <td className="mono">{t.sha.slice(0, 12)}</td>
              <td>{t.protocol}</td>
              <td>{t.risk}{t.allow_weak_tier ? " (weak tier ok)" : ""}</td>
              <td className="muted">{t.stub_profile ?? "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
