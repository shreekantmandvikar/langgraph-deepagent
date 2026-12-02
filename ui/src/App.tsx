import { useEffect, useState } from "react";
import { RunsList } from "./views/RunsList";
import { RunView } from "./views/RunView";
import { NewRun } from "./views/NewRun";
import { Targets } from "./views/Targets";
import { Vectors } from "./views/Vectors";
import { Compare } from "./views/Compare";

function useHash(): string {
  const [hash, setHash] = useState(window.location.hash || "#/runs");
  useEffect(() => {
    const on = () => setHash(window.location.hash || "#/runs");
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return hash;
}

export function App() {
  const hash = useHash();
  const [, section, id] = hash.split("/");
  const nav = [
    ["#/runs", "Runs"],
    ["#/new", "New run"],
    ["#/compare", "Compare"],
    ["#/targets", "Targets"],
    ["#/vectors", "Catalogue"],
  ];
  return (
    <div className="app">
      <header className="top">
        <a className="brand" href="#/runs">RedHarness</a>
        <nav>
          {nav.map(([href, label]) => (
            <a key={href} href={href} className={hash.startsWith(href) ? "active" : ""}>{label}</a>
          ))}
        </nav>
      </header>
      <main>
        {section === "runs" && id ? <RunView runId={id} /> : null}
        {section === "runs" && !id ? <RunsList /> : null}
        {section === "new" ? <NewRun /> : null}
        {section === "targets" ? <Targets /> : null}
        {section === "vectors" ? <Vectors /> : null}
        {section === "compare" ? <Compare key={id ?? ""} initialA={id} /> : null}
      </main>
    </div>
  );
}
