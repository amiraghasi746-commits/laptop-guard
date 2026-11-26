"""Heartbeat writer. The external watchdog compares its age against the config."""

from __future__ import annotations

import threading

from .config import Config
from .statestore import StateStore


class Heartbeat(threading.Thread):
    def __init__(self, state: StateStore, config: Config, stop_event: threading.Event) -> None:
        super().__init__(name="heartbeat", daemon=True)
        self._state = state
        self._config = config
        self._stop = stop_event

    def run(self) -> None:
        fingerprint = self._config.fingerprint()
        while not self._stop.is_set():
            try:
                self._state.heartbeat(fingerprint)
            except OSError:
                pass
            self._stop.wait(self._config.heartbeat_seconds)
