"""Tamper-evident audit log: append-only JSONL with an HMAC-SHA256 hash chain.

Every record commits to the previous record's MAC, so deleting, reordering or
editing an entry breaks verification from that point on. The chain key lives in
the OS keyring, so an attacker with only file access cannot rebuild a valid chain.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from . import secretstore
from .paths import harden_file, state_file

_ZERO = "0" * 64


class AuditLog:
    def __init__(self, filename: str = "audit.log.jsonl") -> None:
        self._key = bytes.fromhex(secretstore.ensure_audit_key())
        self._lock = threading.Lock()
        self.path: Path = state_file(filename)
        self._seq = 0
        self._prev = _ZERO
        if self.path.exists():
            last = self._last_record()
            if last:
                self._seq = int(last["seq"])
                self._prev = str(last["mac"])
        harden_file(self.path)

    def append(self, event: str, **data: object) -> None:
        with self._lock:
            self._seq += 1
            ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
            payload = json.dumps(data, sort_keys=True, ensure_ascii=False, default=str)
            mac = self._mac(self._seq, ts, event, payload, self._prev)
            line = json.dumps(
                {"seq": self._seq, "ts": ts, "event": event, "data": json.loads(payload),
                 "prev": self._prev, "mac": mac},
                ensure_ascii=False, sort_keys=True,
            )
            with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._prev = mac

    def verify(self) -> tuple[bool, int | None, str]:
        """Return (ok, bad_seq, detail). Streams the file, constant memory."""
        with self._lock:
            if not self.path.exists():
                return True, None, "empty"
            prev = _ZERO
            expected = 0
            try:
                with self.path.open("r", encoding="utf-8") as fh:
                    for raw in fh:
                        if not raw.strip():
                            continue
                        rec = json.loads(raw)
                        expected += 1
                        if int(rec["seq"]) != expected:
                            return False, expected, "sequence gap"
                        payload = json.dumps(rec["data"], sort_keys=True,
                                             ensure_ascii=False, default=str)
                        want = self._mac(expected, rec["ts"], rec["event"], payload, prev)
                        if not hmac.compare_digest(want, str(rec["mac"])):
                            return False, expected, "mac mismatch"
                        if not hmac.compare_digest(prev, str(rec["prev"])):
                            return False, expected, "link mismatch"
                        prev = str(rec["mac"])
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                return False, expected + 1, f"corrupt record: {exc}"
            return True, None, f"{expected} records verified"

    def tail(self, count: int = 20) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open("r", encoding="utf-8") as fh:
            lines = fh.readlines()[-count:]
        out: list[dict] = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out

    def _mac(self, seq: int, ts: str, event: str, payload: str, prev: str) -> str:
        msg = f"{seq}|{ts}|{event}|{payload}|{prev}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def _last_record(self) -> dict | None:
        try:
            size = self.path.stat().st_size
            with self.path.open("rb") as fh:
                fh.seek(max(0, size - 8192))
                blob = fh.read()
        except OSError:
            return None
        for line in reversed(blob.split(b"\n")):
            if not line.strip():
                continue
            try:
                return json.loads(line.decode("utf-8"))
            except json.JSONDecodeError:
                return None
        return None


def now_ms() -> int:
    return int(time.time() * 1000)
