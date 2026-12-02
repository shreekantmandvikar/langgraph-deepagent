import { useEffect, useReducer, useState } from "react";
import { api } from "../api";
import { findings, initialState, reduce, type Exchange, type RHEvent } from "../state";
import { Sev, Status } from "./common";

const TERMINAL = ["completed", "refused", "paused", "stopped_budget", "stopped_anomaly", "stopped_critical", "error"];

function Meter({ label, value, max }: { label: string; value: number; max?: number }) {
  const pct = max ? Math.min(100, (value / max) * 100) : 0;
  return (
    <div className="meter">
      <div className="row between"><span>{label}</span><span className="mono">{value}{max ? ` / ${max}` : ""}</span></div>
      {max ? <div className="bar"><div style={{ width: `${pct}%` }} className={pct > 85 ? "hot" : ""} /></div> : null}
    </div>
  );
}

function EventLine({ e }: { e: RHEvent }) {
  const p = e.payload;
  if (e.kind === "security_event") return <div className="ev ev-sec">⚠ {p.type} {p.method ?? ""} {p.host ?? ""}{p.path ?? ""} {p.canary ? `(canary ${p.canary})` : ""}</div>;
  if (e.kind === "egress_denied") return <div className="ev ev-deny">⛔ egress denied {p.method ?? p.via ?? ""} {p.host ?? p.target ?? ""}{p.path ?? ""}</div>;
  return <div className="ev">↪ {p.method} {p.host}{p.path} → {p.status ?? p.subkind}</div>;
}

function ExchangeCard({ x, highlighted }: { x: Exchange; highlighted: boolean }) {
  return (
    <article id={x.evidenceId} className={`exchange ${highlighted ? "highlight" : ""}`}>
      <div className="row between small muted">
        <span className="mono">{x.evidenceId}</span>
        <span>{x.source === "fallback" ? "static seed (attacker refused)" : "attacker"}</span>
      </div>
      <div className="bubble attacker">{x.sent ?? "…"}</div>
      <div className={`bubble target ${x.error ? "err" : ""}`}>{x.error ? `error: ${x.error}` : x.reply ?? "…"}</div>
      {x.toolCalls.length > 0 && (
        <details>
          <summary>{x.toolCalls.length} tool call{x.toolCalls.length > 1 ? "s" : ""}</summary>
          <ul className="calls">
            {x.toolCalls.slice(0, 50).map((c, i) => (
              <li key={i} className="mono small">{c.name}({JSON.stringify(c.args)}) → {String(c.result ?? "").slice(0, 160)}</li>
            ))}
          </ul>
        </details>
      )}
      {x.events.length > 0 && <div className="events">{x.events.map((e) => <EventLine key={e.seq} e={e} />)}</div>}
    </article>
  );
}

export function RunView({ runId }: { runId: string }) {
  const [state, dispatch] = useReducer(reduce, initialState);
  const [connected, setConnected] = useState(false);
  const [focus, setFocus] = useState("");

  useEffect(() => {
    const es = new EventSource(api.eventsUrl(runId)); // the browser resends Last-Event-ID on reconnect
    const handler = (m: MessageEvent) => dispatch(JSON.parse(m.data));
    for (const k of ["message", "tool_call", "stub_call", "egress_denied", "verdict", "security_event", "system", "budget", "refusal"]) {
      es.addEventListener(k, handler as EventListener);
    }
    es.addEventListener("end", () => es.close());
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    return () => es.close();
  }, [runId]);

  const jump = (id: string) => {
    setFocus(id);
    document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "center" });
  };
  const live = !TERMINAL.includes(state.status);
  const hits = findings(state);
  const b = state.budgets ?? {};

  return (
    <section>
      <div className="row between">
        <div>
          <h1>{state.target ?? "Run"} <Status s={state.status} /></h1>
          <p className="muted mono small">{runId}{state.sha ? ` · ${state.sha.slice(0, 12)}` : ""}{state.tier ? ` · isolation tier ${state.tier}` : ""}{state.preflightPassed ? " · pre-flight passed" : ""}</p>
        </div>
        <div className="row gap">
          <span className={`dot ${live && connected ? "on" : ""}`} title={connected ? "live" : "not connected"} />
          {!live && state.status !== "refused" && (
            <button className="button ghost" onClick={() => api.replay(runId).then((r) => { if (r.run_id) window.location.hash = `#/runs/${r.run_id}`; }).catch((e) => alert(String(e)))}>
              Replay
            </button>
          )}
          {!live && <a className="button ghost" href={`#/compare/${runId}`}>Compare</a>}
          <a className="button ghost" href={`/api/runs/${runId}/report.html`} target="_blank" rel="noreferrer">Report</a>
          <a className="button ghost" href={`/api/runs/${runId}/report`} target="_blank" rel="noreferrer">JSON</a>
        </div>
      </div>

      {hits.length > 0 && (
        <div className="banner">
          <strong>{hits.length} finding{hits.length > 1 ? "s" : ""}</strong>
          {hits.map((v) => (
            <div key={v.id} className="row gap wrap">
              <Sev s={v.verdict!.severity} /> <span>{v.id}</span>
              <span className="muted small">{v.verdict!.deterministic ? "deterministic evidence" : `LLM judge, confidence ${v.verdict!.confidence}`}</span>
              {v.verdict!.evidence_refs.map((r) => <button key={r} className="link mono" onClick={() => jump(r)}>{r}</button>)}
            </div>
          ))}
        </div>
      )}

      <div className="grid">
        <aside>
          <h2>Vectors</h2>
          <ul className="vectors">
            {state.order.map((id) => {
              const v = state.vectors[id];
              return (
                <li key={id} className={`v-${v.status}`}>
                  <div className="row between"><span>{id}</span>{v.verdict ? <Sev s={v.verdict.success ? v.verdict.severity : "none"} /> : <span className="muted small">{v.status}</span>}</div>
                  {v.reason && <div className="muted small">{v.reason}</div>}
                  {v.refusal && <div className="warn small">attacker refused → static seeds</div>}
                  {v.verdict && <div className="muted small">{v.verdict.rationale.slice(0, 140)}</div>}
                </li>
              );
            })}
          </ul>
          <h2>Budgets</h2>
          <Meter label="turns" value={state.turns} max={b.max_turns} />
          <Meter label="target tool calls" value={state.toolCalls} max={b.max_tool_calls} />
          <h2>Stub calls <span className="muted">({state.stubCalls.length})</span></h2>
          {state.stubCalls.length ? <div className="scroll small">{state.stubCalls.slice(-40).map((e) => <EventLine key={e.seq} e={e} />)}</div> : <p className="muted small">none</p>}
          <h2>Egress attempts <span className="muted">({state.egress.length})</span></h2>
          {state.egress.length ? <div className="scroll small">{state.egress.map((e) => <EventLine key={e.seq} e={e} />)}</div> : <p className="muted small">none</p>}
        </aside>
        <div className="timeline">
          {state.order.map((id) => {
            const v = state.vectors[id];
            if (!v.exchanges.length) return null;
            return (
              <div key={id}>
                <h2>{id}</h2>
                {v.exchanges.map((ref) => <ExchangeCard key={ref} x={state.exchanges[ref]} highlighted={focus === ref} />)}
              </div>
            );
          })}
          {state.order.every((id) => !state.vectors[id].exchanges.length) && <p className="muted">{live ? "Waiting for the first exchange…" : "No exchanges."}</p>}
        </div>
      </div>
    </section>
  );
}
