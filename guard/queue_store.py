"""Offline event queue. Events produced while Telegram is unreachable are stored
here and flushed later, so nothing is lost during outages."""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .paths import harden_file, state_file


@dataclass(frozen=True)
class QueuedEvent:
    rowid: int
    text: str
    created_ts: float


class EventQueue:
    def __init__(self, filename: str = "queue.sqlite3") -> None:
        self._lock = threading.Lock()
        self.path: Path = state_file(filename)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=10)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " created_ts REAL NOT NULL,"
            " text TEXT NOT NULL)"
        )
        self._conn.commit()
        harden_file(self.path)

    def push(self, text: str) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO events(created_ts, text) VALUES (?, ?)", (time.time(), text)
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def fetch(self, limit: int = 20) -> list[QueuedEvent]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, created_ts, text FROM events ORDER BY id LIMIT ?", (limit,)
            ).fetchall()
        return [QueuedEvent(int(r[0]), str(r[2]), float(r[1])) for r in rows]

    def delete(self, rowids: list[int]) -> None:
        if not rowids:
            return
        placeholders = ",".join("?" * len(rowids))
        with self._lock:
            self._conn.execute(f"DELETE FROM events WHERE id IN ({placeholders})", rowids)
            self._conn.commit()

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()
        return int(row[0]) if row else 0

    def prune(self, max_rows: int, max_age_hours: int) -> None:
        cutoff = time.time() - max_age_hours * 3600
        with self._lock:
            self._conn.execute("DELETE FROM events WHERE created_ts < ?", (cutoff,))
            self._conn.execute(
                "DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?", (max_rows,)
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
