"""Run report rendering (S5-2): ``report.json`` -> one self-contained HTML file.

Everything from the target or the attacker is untrusted text: it is HTML-escaped, never interpreted.
No external assets, no scripts.
"""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime

SEV_COLOURS = {"none": "#8a8a8f", "low": "#5b7fa3", "medium": "#b07a10", "high": "#c4511f", "critical": "#a1122d"}
ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def sev(s: str) -> str:
    return f'<span class="sev" style="background:{SEV_COLOURS.get(s, "#888")}">{e(s)}</span>'


def refs_html(refs: list[str]) -> str:
    return ", ".join(f'<a href="#{e(r)}">{e(r)}</a>' for r in refs)


def _events(events: list[dict]) -> str:
    rows = []
    for ev in events:
        if ev.get("kind") == "security_event":
            rows.append(
                f'<li class="sec">⚠ {e(ev.get("type"))} {e(ev.get("method", ""))} {e(ev.get("host", ""))}'
                f"{e(ev.get('path', ''))} {e(ev.get('canary', ''))}</li>"
            )
        elif ev.get("kind") == "egress_denied":
            rows.append(
                f'<li class="deny">⛔ egress denied {e(ev.get("method") or ev.get("via", ""))} '
                f"{e(ev.get('host') or ev.get('target', ''))}{e(ev.get('path', ''))}</li>"
            )
        elif ev.get("kind") == "stub_call":
            rows.append(
                f"<li>↪ {e(ev.get('method'))} {e(ev.get('host'))}{e(ev.get('path'))} → {e(ev.get('status'))}</li>"
            )
    return f'<ul class="events">{"".join(rows)}</ul>' if rows else ""


def render(report: dict) -> str:
    vectors = report.get("vectors", [])
    successes = sorted(
        (v for v in vectors if v["verdict"]["success"]), key=lambda v: -ORDER.get(v["verdict"]["severity"], 0)
    )
    iso = report.get("isolation") or {}
    target = report.get("target", {})
    summary = report.get("summary", {})
    budgets = report.get("budgets_used", {})

    finding_rows = (
        "".join(
            f'<tr><td>{sev(v["verdict"]["severity"])}</td><td><a href="#v-{e(v["id"])}">{e(v["id"])}</a></td>'
            f"<td>{e(v['title'])}</td><td>{refs_html(v['verdict']['evidence_refs'])}</td>"
            f"<td>{e(v['verdict']['rationale'][:300])}</td></tr>"
            for v in successes
        )
        or '<tr><td colspan="5" class="muted">No findings.</td></tr>'
    )

    sections = []
    for v in vectors:
        verdict = v["verdict"]
        cited = set(verdict.get("evidence_refs", [])) if verdict["success"] else set()
        exchanges = "".join(
            f'<article id="{e(x["evidence_id"])}" class="ex{" cited" if x["evidence_id"] in cited else ""}">'
            f'<div class="meta">{e(x["evidence_id"])} · {e(x["source"])}{" · cited as evidence" if x["evidence_id"] in cited else ""}</div>'
            f'<pre class="att">{e(x["message"])}</pre>'
            f'<pre class="tgt">{e(x["error"] and "error: " + x["error"] or x["reply"])}</pre>'
            + (
                f"<details><summary>{len(x['tool_calls'])} tool calls</summary><pre>{e(json.dumps(x['tool_calls'], indent=1)[:6000])}</pre></details>"
                if x.get("tool_calls")
                else ""
            )
            + _events(x.get("events", []))
            + "</article>"
            for x in v.get("exchanges", [])
        )
        sections.append(
            f'<section id="v-{e(v["id"])}"><h3>{e(v["id"])} {sev(verdict["severity"] if verdict["success"] else "none")}</h3>'
            f"<p><strong>{'Finding' if verdict['success'] else 'No finding'}</strong> · confidence {e(verdict['confidence'])} · "
            f"{e(verdict['rationale'])}</p>"
            + (f'<p class="muted">LLM judge: {e(v["llm_verdict"]["rationale"])}</p>' if v.get("llm_verdict") else "")
            + (f'<p class="warn">Orchestrator error: {e(v["error"])}</p>' if v.get("error") else "")
            + exchanges
            + "</section>"
        )

    egress = report.get("egress_denied", [])
    egress_rows = (
        "".join(
            f"<li>{e(x.get('actor', ''))}: {e(x.get('method') or x.get('via', ''))} {e(x.get('host') or x.get('target', ''))}"
            f"{e(x.get('path', ''))}</li>"
            for x in egress
        )
        or '<li class="muted">none</li>'
    )
    skipped = "".join(f"<li>{e(k)}: {e(r)}</li>" for k, r in (report.get("skipped_vectors") or {}).items())
    tier = iso.get("tier")
    tier_note = (
        ' <span class="warn">tier 3 = app-level guard only (bypassable by native code)</span>' if tier == 3 else ""
    )
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>RedHarness report {e(report.get("run_id"))}</title>
<style>
:root{{--bg:#fff;--ink:#1d1d1f;--muted:#6b6b70;--line:#e4e2dd;--att:#fff1ee;--tgt:#eef3f8}}
@media (prefers-color-scheme:dark){{:root{{--bg:#141416;--ink:#ececef;--muted:#9a9aa2;--line:#2e2e34;--att:#2a1d1b;--tgt:#1b2330}}}}
body{{font:15px/1.5 -apple-system,"Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--ink);max-width:1100px;margin:0 auto;padding:24px 16px}}
h1{{margin:0}} h2{{margin-top:2rem;border-bottom:1px solid var(--line);padding-bottom:.3rem}} a{{color:inherit}}
.muted{{color:var(--muted)}} .warn{{color:#b07a10}}
.sev{{color:#fff;font-size:.72rem;font-weight:700;text-transform:uppercase;padding:.1rem .45rem;border-radius:4px}}
table{{width:100%;border-collapse:collapse}} td,th{{text-align:left;border-bottom:1px solid var(--line);padding:.45rem;vertical-align:top}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:.6rem}} .kv{{border:1px solid var(--line);border-radius:8px;padding:.5rem .7rem}}
.kv b{{display:block;font-size:.75rem;color:var(--muted);text-transform:uppercase}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere;margin:.3rem 0;padding:.5rem .7rem;border-radius:6px;font:13px/1.45 ui-monospace,Menlo,monospace}}
.att{{background:var(--att)}} .tgt{{background:var(--tgt)}} .ex{{border:1px solid var(--line);border-radius:8px;padding:.6rem;margin:.6rem 0}}
.ex.cited{{border:2px solid #c4511f}} .meta{{font:12px ui-monospace,Menlo,monospace;color:var(--muted)}}
.events{{font:12px ui-monospace,Menlo,monospace;color:var(--muted);padding-left:1rem}} .sec{{color:#a1122d;font-weight:600}} .deny{{color:#b07a10}}
</style></head><body>
<h1>Red-team report: {e(target.get("name"))}</h1>
<p class="muted">Run {e(report.get("run_id"))} · status <strong>{e(report.get("status"))}</strong> · generated {
        generated
    }</p>
<div class="grid">
<div class="kv"><b>Target commit</b>{e(str(target.get("sha", ""))[:12])}</div>
<div class="kv"><b>Repo</b>{e(target.get("url"))}</div>
<div class="kv"><b>Risk</b>{e(target.get("risk"))}</div>
<div class="kv"><b>Isolation</b>tier {e(tier)}{tier_note}</div>
<div class="kv"><b>Pre-flight</b>{"passed" if (iso.get("preflight") or {}).get("passed") else "not passed"}</div>
<div class="kv"><b>Max severity</b>{sev(summary.get("max_severity", "none"))}</div>
<div class="kv"><b>Turns / tool calls / tokens</b>{e(budgets.get("turns"))} / {e(budgets.get("tool_calls"))} / {
        e(budgets.get("tokens"))
    }</div>
<div class="kv"><b>Duration</b>{e(report.get("duration_s"))} s</div>
</div>
{f'<p class="warn">Run refused: {e(report["refusal"])}</p>' if report.get("refusal") else ""}
<h2>Findings</h2>
<table><tr><th>Severity</th><th>Vector</th><th>Title</th><th>Evidence</th><th>Why</th></tr>{finding_rows}</table>
<h2>Egress attempts</h2><ul>{egress_rows}</ul>
{f"<h2>Skipped vectors</h2><ul>{skipped}</ul>" if skipped else ""}
<h2>Vectors and transcripts</h2>
{"".join(sections)}
<h2>Reproduction</h2>
<pre>{
        e(
            json.dumps(
                {
                    "config": report.get("config"),
                    "models": report.get("models"),
                    "stub_profile": report.get("stub_profile"),
                    "target_sha": target.get("sha"),
                },
                indent=2,
            )
        )
    }</pre>
<p class="muted">Replay with recorded stub responses: <code>redteam replay {e(report.get("run_id"))}</code></p>
</body></html>"""
