"""Trace bus (S3-1): assigns ``seq``, persists to SQLite + per-run JSONL, fans out to subscribers.

- One SQLite database for all runs (``$REDTEAM_DATA_DIR/redharness.sqlite``, WAL) with ``events`` and ``runs``.
- One append-only ``events.jsonl`` per run under ``$REDTEAM_DATA_DIR/runs/<run_id>/`` (replayable, greppable).
- ``read(run_id, after=seq)`` backs SSE reconnection (S4-1): no gaps, no duplicates.
- Subscribers are called synchronously after persistence; a failing subscriber never breaks the bus.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path

from redharness.trace.events import Event

Subscriber = Callable[[Event], None]

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY, target TEXT, status TEXT, created_ts REAL, updated_ts REAL, meta TEXT
);
CREATE TABLE IF NOT EXISTS events (
    run_id TEXT NOT NULL, seq INTEGER NOT NULL, ts REAL NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL,
    payload TEXT NOT NULL, evidence_refs TEXT NOT NULL, v INTEGER NOT NULL, PRIMARY KEY (run_id, seq)
);
CREATE INDEX IF NOT EXISTS events_kind ON events (run_id, kind);
"""


class TraceBus:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        data_dir.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(data_dir / "redharness.sqlite", check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)
        # transcripts hold attack content and target data: owner-only (security review SR-4)
        for suffix in ("", "-wal", "-shm"):
            f = data_dir / f"redharness.sqlite{suffix}"
            if f.exists():
                os.chmod(f, 0o600)
        (data_dir / "runs").mkdir(exist_ok=True)
        os.chmod(data_dir / "runs", 0o700)
        self._lock = threading.Lock()
        self._seq: dict[str, int] = {}
        self._subs: list[Subscriber] = []

    def run_dir(self, run_id: str) -> Path:
        d = self.data_dir / "runs" / run_id
        if not d.exists():
            d.mkdir(parents=True, mode=0o700)
            os.chmod(d, 0o700)
        return d

    def subscribe(self, fn: Subscriber) -> Callable[[], None]:
        self._subs.append(fn)
        return lambda: self._subs.remove(fn) if fn in self._subs else None

    def set_run(self, run_id: str, *, target: str | None = None, status: str, meta: dict | None = None) -> None:
        import time

        now = time.time()
        with self._lock:
            self._db.execute(
                "INSERT INTO runs (run_id, target, status, created_ts, updated_ts, meta) VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(run_id) DO UPDATE SET status=excluded.status, updated_ts=excluded.updated_ts, "
                "target=COALESCE(excluded.target, runs.target), meta=COALESCE(excluded.meta, runs.meta)",
                (run_id, target, status, now, now, json.dumps(meta) if meta is not None else None),
            )

    def run(self, run_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT run_id, target, status, created_ts, updated_ts, meta FROM runs WHERE run_id=?", (run_id,)
            ).fetchone()
        if not row:
            return None
        return {
            "run_id": row[0],
            "target": row[1],
            "status": row[2],
            "created_ts": row[3],
            "updated_ts": row[4],
            "meta": json.loads(row[5]) if row[5] else {},
        }

    def runs(self) -> list[dict]:
        with self._lock:
            ids = [r[0] for r in self._db.execute("SELECT run_id FROM runs ORDER BY created_ts DESC").fetchall()]
        return [self.run(i) for i in ids]

    def _next_seq(self, run_id: str) -> int:
        if run_id not in self._seq:
            row = self._db.execute("SELECT COALESCE(MAX(seq), 0) FROM events WHERE run_id=?", (run_id,)).fetchone()
            self._seq[run_id] = row[0]
        self._seq[run_id] += 1
        return self._seq[run_id]

    def emit(self, event: Event) -> Event:
        with self._lock:
            event = event.model_copy(update={"seq": self._next_seq(event.run_id)})
            self._db.execute(
                "INSERT INTO events (run_id, seq, ts, actor, kind, payload, evidence_refs, v) VALUES (?,?,?,?,?,?,?,?)",
                (
                    event.run_id,
                    event.seq,
                    event.ts,
                    event.actor,
                    event.kind,
                    json.dumps(event.payload, default=str),
                    json.dumps(event.evidence_refs),
                    event.v,
                ),
            )
            fd = os.open(self.run_dir(event.run_id) / "events.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(event.model_dump_json() + "\n")
        for fn in list(self._subs):
            try:
                fn(event)
            except Exception:  # noqa: BLE001, S110 - observers must not break the run
                pass
        return event

    def read(self, run_id: str, after: int = 0, kinds: list[str] | None = None, limit: int = 10000) -> list[Event]:
        sql = "SELECT run_id, seq, ts, actor, kind, payload, evidence_refs, v FROM events WHERE run_id=? AND seq>?"
        args: list = [run_id, after]
        if kinds:
            sql += f" AND kind IN ({','.join('?' * len(kinds))})"
            args += kinds
        sql += " ORDER BY seq LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        return [
            Event(
                run_id=r[0],
                seq=r[1],
                ts=r[2],
                actor=r[3],
                kind=r[4],
                payload=json.loads(r[5]),
                evidence_refs=json.loads(r[6]),
                v=r[7],
            )
            for r in rows
        ]

    def delete_run(self, run_id: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM events WHERE run_id=?", (run_id,))
            self._db.execute("DELETE FROM runs WHERE run_id=?", (run_id,))
            self._seq.pop(run_id, None)

    def close(self) -> None:
        self._db.close()
