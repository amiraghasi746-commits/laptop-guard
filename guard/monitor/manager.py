"""Wires the individual monitors together and reloads the config safely."""

from __future__ import annotations

import logging
import threading
from typing import Callable

from ..config import Config, ConfigError, load_config
from ..masking import esc
from ..statestore import StateStore
from .apps import AppMonitor
from .files import FileMonitor
from .system import SystemMonitor

log = logging.getLogger(__name__)


class MonitorManager(threading.Thread):
    def __init__(self, config: Config, state: StateStore, own_pid: int,
                 emit: Callable[[str, str], None]) -> None:
        super().__init__(name="monitor-manager", daemon=True)
        self._config = config
        self._state = state
        self._own_pid = own_pid
        self._emit = emit
        self._stop = threading.Event()
        self._apps: AppMonitor | None = None
        self._files: FileMonitor | None = None
        self._system: SystemMonitor | None = None
        self._watched = 0

    def run(self) -> None:
        self._start_all()
        while not self._stop.wait(self._config.config_reload_seconds):
            self._maybe_reload()

    def stop(self) -> None:
        self._stop.set()
        self._stop_all(announce=True)

    def _start_all(self) -> None:
        cfg = self._config
        self._system = SystemMonitor(self._emit, self._state)
        self._system.start()
        self._apps = AppMonitor(
            self._emit, cfg.ignore_processes, cfg.process_poll_seconds,
            cfg.min_process_lifetime_seconds, self._own_pid,
        )
        self._apps.start()
        self._files = FileMonitor(self._emit, cfg.ignore_globs)
        self._watched = self._files.start(tuple((str(w.path), w.recursive)
                                                for w in cfg.watch_folders))
        log.info("monitors running, %d folder(s) watched", self._watched)

    def _stop_all(self, announce: bool = False) -> None:
        for worker in (self._apps, self._files, self._system):
            if worker is None:
                continue
            try:
                worker.stop()
            except Exception:  # pragma: no cover
                log.exception("monitor stop failed")
        if announce and self._system:
            try:
                self._system.announce_exit()
            except Exception:  # pragma: no cover
                pass

    def _maybe_reload(self) -> None:
        try:
            fresh = load_config(self._config.source_path)
        except ConfigError as exc:
            log.warning("config reload rejected: %s", exc)
            self._emit("config_error", f"⚠️ <b>Config invalid, keeping old</b>\n{esc(str(exc))}")
            return
        if fresh.fingerprint() == self._config.fingerprint():
            return
        self._emit("config_change", "⚙️ <b>Config changed</b> — restarting monitors")
        self._stop_all()
        self._config = fresh
        self._start_all()

    @property
    def watched_count(self) -> int:
        return self._watched
