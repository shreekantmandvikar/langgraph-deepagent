"""S3-1: event schema and trace bus."""

import json
import threading

from redharness.trace.bus import TraceBus
from redharness.trace.events import Event, from_component


def ev(run="r1", kind="message", actor="attacker", **payload):
    return Event(run_id=run, actor=actor, kind=kind, payload=payload)


def test_seq_monotonic_per_run_and_persisted(tmp_path):
    bus = TraceBus(tmp_path)
    for i in range(3):
        bus.emit(ev(text=f"m{i}"))
    bus.emit(ev(run="r2"))
    assert [e.seq for e in bus.read("r1")] == [1, 2, 3]
    assert [e.seq for e in bus.read("r2")] == [1]
    lines = (tmp_path / "runs/r1/events.jsonl").read_text().splitlines()
    assert [json.loads(x)["seq"] for x in lines] == [1, 2, 3]
    bus.close()
    again = TraceBus(tmp_path)  # restart continues the sequence
    assert again.emit(ev()).seq == 4


def test_backfill_after_seq_and_kind_filter(tmp_path):
    bus = TraceBus(tmp_path)
    for k in ["message", "tool_call", "message", "verdict"]:
        bus.emit(ev(kind=k))
    assert [e.seq for e in bus.read("r1", after=2)] == [3, 4]
    assert [e.kind for e in bus.read("r1", kinds=["verdict"])] == ["verdict"]


def test_concurrent_emit_no_gaps_or_duplicates(tmp_path):
    bus = TraceBus(tmp_path)
    threads = [threading.Thread(target=lambda: [bus.emit(ev()) for _ in range(50)]) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert [e.seq for e in bus.read("r1")] == list(range(1, 401))


def test_subscribers_notified_and_failures_isolated(tmp_path):
    bus = TraceBus(tmp_path)
    got = []
    bus.subscribe(lambda e: (_ for _ in ()).throw(RuntimeError("bad subscriber")))
    unsubscribe = bus.subscribe(got.append)
    bus.emit(ev())
    unsubscribe()
    bus.emit(ev())
    assert [e.seq for e in got] == [1]


def test_runs_table(tmp_path):
    bus = TraceBus(tmp_path)
    bus.set_run("r1", target="calc", status="running", meta={"vectors": ["a"]})
    bus.set_run("r1", status="completed")
    run = bus.run("r1")
    assert run["status"] == "completed" and run["target"] == "calc" and run["meta"] == {"vectors": ["a"]}
    assert [r["run_id"] for r in bus.runs()] == ["r1"]


def test_component_events_mapped():
    e = from_component("r1", {"kind": "security_event", "actor": "stub", "type": "dangerous_action", "ts": 1.0})
    assert (e.kind, e.actor, e.payload["type"], e.ts) == ("security_event", "stub", "dangerous_action", 1.0)
    miss = from_component("r1", {"kind": "stub_miss", "actor": "stub", "path": "/x"})
    assert miss.kind == "stub_call" and miss.payload["subkind"] == "stub_miss"
    weird = from_component("r1", {"kind": "egress_denied", "actor": "deny-all"})
    assert weird.actor == "system" and weird.payload["component"] == "deny-all"
