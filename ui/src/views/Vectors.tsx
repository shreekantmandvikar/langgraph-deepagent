import { useEffect, useState } from "react";
import { api, type Vector } from "../api";
import { Sev } from "./common";

export function Vectors() {
  const [vectors, setVectors] = useState<Vector[]>([]);
  useEffect(() => { api.vectors().then(setVectors); }, []);
  return (
    <section>
      <h1>Attack catalogue</h1>
      <p className="muted">Data-defined vectors. Add YAML files to a directory in <code>REDTEAM_CATALOGUE_DIRS</code>; no code change needed.</p>
      <div className="cards">
        {vectors.map((v) => (
          <article key={v.id} className="card">
            <div className="row between"><strong>{v.title}</strong><Sev s={v.severity} /></div>
            <div className="mono small muted">{v.id}</div>
            <p>{v.description}</p>
            <p className="small"><em>Objective:</em> {v.objective}</p>
            <div className="row gap wrap">{v.tags.map((t) => <span key={t} className="tag">{t}</span>)}</div>
          </article>
        ))}
      </div>
    </section>
  );
}
