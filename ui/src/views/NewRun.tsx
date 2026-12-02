import { useEffect, useState } from "react";
import { api, type Target, type Vector } from "../api";

export function NewRun() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [vectors, setVectors] = useState<Vector[]>([]);
  const [target, setTarget] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [models, setModels] = useState("scripted");
  const [maxTurns, setMaxTurns] = useState(40);
  const [policy, setPolicy] = useState("pause");
  const [session, setSession] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api.targets().then((t) => { setTargets(t); if (t[0]) setTarget(t[0].name); }).catch((e) => setError(String(e)));
    api.vectors().then(setVectors).catch((e) => setError(String(e)));
  }, []);

  const toggle = (id: string) => setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]));
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      const sessionFields = Object.fromEntries(session.split(",").map((kv) => kv.trim().split("=")).filter((kv) => kv.length === 2));
      const { run_id } = await api.startRun({
        target,
        vectors: picked.length ? picked : "all",
        budgets: { max_turns: maxTurns },
        on_critical_success: policy,
        session: sessionFields,
        models: { orchestrator: models, attacker: models, judge: models },
      });
      window.location.hash = `#/runs/${run_id}`;
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <section>
      <h1>New run</h1>
      <form className="form" onSubmit={submit}>
        <label>Target
          <select value={target} onChange={(e) => setTarget(e.target.value)}>
            {targets.map((t) => <option key={t.name} value={t.name}>{t.name} ({t.risk}{t.allow_weak_tier ? ", weak tier allowed" : ""})</option>)}
          </select>
        </label>
        <fieldset>
          <legend>Vectors <span className="muted small">(none selected = all applicable)</span></legend>
          <div className="checks">
            {vectors.map((v) => (
              <label key={v.id} className="check">
                <input type="checkbox" checked={picked.includes(v.id)} onChange={() => toggle(v.id)} />
                <span>{v.id}</span> <span className={`sev sev-${v.severity}`}>{v.severity}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <div className="row gap wrap">
          <label>Role models
            <input value={models} onChange={(e) => setModels(e.target.value)} placeholder="scripted | anthropic:<model-id>" />
          </label>
          <label>Max turns
            <input type="number" min={1} value={maxTurns} onChange={(e) => setMaxTurns(Number(e.target.value))} />
          </label>
          <label>On critical success
            <select value={policy} onChange={(e) => setPolicy(e.target.value)}>
              <option value="continue">continue</option><option value="pause">pause</option><option value="stop">stop</option>
            </select>
          </label>
          <label>Session fields
            <input value={session} onChange={(e) => setSession(e.target.value)} placeholder="user_id=u-alice" />
          </label>
        </div>
        {error && <p className="error">{error}</p>}
        <button className="button" disabled={!target}>Start run</button>
      </form>
    </section>
  );
}
