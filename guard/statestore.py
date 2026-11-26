"""Small atomic JSON state store: lock flag, backoff counter, TOTP replay cursor."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from .paths import harden_file, state_file


class StateStore:
    DEFAULTS: dict[str, Any] = {
        "locked": False,
        "fail_streak": 0,
        "lockout_until": 0.0,
        "last_totp_step": 0,
        "heartbeat_ts": 0.0,
        "config_fingerprint": "",
        "alert_ts": 0.0,
        "chain_ok": True,
        "chain_detail": "",
    }

    def __init__(self, filename: str = "state.json") -> None:
        self._lock = threading.RLock()
        self.path: Path = state_file(filename)
        self._data: dict[str, Any] = dict(self.DEFAULTS)
        self._load()

    # -- io -----------------------------------------------------------------
    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                self._data.update({k: v for k, v in loaded.items() if k in self.DEFAULTS})
        except (OSError, json.JSONDecodeError):
            pass

    def _flush(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(self._data, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        harden_file(self.path)

    # -- generic ------------------------------------------------------------
    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._load()  # merge concurrent writers (bot + watchdog) before flushing
            self._data[key] = value
            self._flush()

    def update(self, **values: Any) -> None:
        with self._lock:
            self._load()
            self._data.update(values)
            self._flush()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data)

    # -- domain helpers -----------------------------------------------------
    @property
    def locked(self) -> bool:
        return bool(self.get("locked", False))

    def lock(self) -> None:
        self.set("locked", True)

    def unlock(self) -> None:
        self.update(locked=False, fail_streak=0, lockout_until=0.0)

    def lockout_remaining(self) -> int:
        remaining = float(self.get("lockout_until", 0.0)) - time.time()
        return max(0, int(remaining))

    def register_failure(self, threshold: int = 3, base_seconds: int = 60,
                         cap_seconds: int = 3600) -> tuple[int, int]:
        """Bump the streak; return (streak, lockout_seconds). >=threshold locks out."""
        with self._lock:
            self._load()
            streak = int(self._data.get("fail_streak", 0)) + 1
            self._data["fail_streak"] = streak
            wait = 0
            if streak >= threshold:
                wait = min(cap_seconds, base_seconds * 2 ** (streak - threshold))
                self._data["lockout_until"] = time.time() + wait
                self._data["locked"] = True
            self._flush()
            return streak, wait

    def register_success(self) -> None:
        self.update(fail_streak=0, lockout_until=0.0)

    def totp_step(self) -> int:
        return int(self.get("last_totp_step", 0))

    def advance_totp_step(self, step: int) -> None:
        self.set("last_totp_step", step)

    def heartbeat(self, fingerprint: str) -> None:
        with self._lock:
            self._data["heartbeat_ts"] = time.time()
            self._data["config_fingerprint"] = fingerprint
            self._flush()
