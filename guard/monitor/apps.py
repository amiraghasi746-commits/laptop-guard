"""App open/close detector.

Diffing the process table is noisy, so on Windows only processes that own a
visible, non-tool, non-zero-sized top-level window count as "apps". Elsewhere every
non-kernel process counts. Very short-lived and ignored processes are skipped.
"""

from __future__ import annotations

import ctypes
import logging
import os
import threading
import time
from ctypes import wintypes

import psutil

from ..masking import esc

log = logging.getLogger(__name__)

_EMIT_ON_CLOSE_MAX_AGE = 6 * 3600


def _visible_window_pids() -> set[int]:
    if os.name != "nt":
        return set()
    pids: set[int] = set()
    user32 = ctypes.windll.user32  # type: ignore[attr-defined]
    enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _callback(hwnd, _lparam):
        if not user32.IsWindowVisible(hwnd):
            return True
        if user32.GetWindow(hwnd, 4):  # GW_OWNER -> tool windows have one
            return True
        rect = wintypes.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rect))
        if rect.right - rect.left <= 0 or rect.bottom - rect.top <= 0:
            return True
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value:
            pids.add(int(pid.value))
        return True

    user32.EnumWindows(enum_proc(_callback), 0)
    return pids


class AppMonitor(threading.Thread):
    def __init__(self, emit, ignore: tuple[str, ...], poll_seconds: float,
                 min_lifetime: float, own_pid: int) -> None:
        super().__init__(name="app-monitor", daemon=True)
        self._emit = emit
        self._ignore = {name.lower() for name in ignore}
        self._poll = poll_seconds
        self._min_life = min_lifetime
        self._own = own_pid
        self._stop = threading.Event()
        self._seen: dict[int, tuple[str, float]] = {}

    def run(self) -> None:
        self._seen = self._snapshot()
        while not self._stop.wait(self._poll):
            try:
                current = self._snapshot()
            except (psutil.Error, OSError):
                continue
            for pid, (name, started) in current.items():
                if pid not in self._seen and time.time() - started >= self._min_life:
                    self._emit("app_open", f"🪟 <b>App opened</b>: {esc(name)}")
            for pid, (name, started) in self._seen.items():
                if pid not in current and time.time() - started < _EMIT_ON_CLOSE_MAX_AGE:
                    self._emit("app_close", f"🚪 <b>App closed</b>: {esc(name)}")
            self._seen = current

    def stop(self) -> None:
        self._stop.set()

    def _snapshot(self) -> dict[int, tuple[str, float]]:
        result: dict[int, tuple[str, float]] = {}
        visible = _visible_window_pids()
        for proc in psutil.process_iter(["pid", "name", "create_time", "username"]):
            try:
                pid = int(proc.info["pid"] or 0)
                if not pid or pid == self._own:
                    continue
                if visible and pid not in visible:
                    continue
                name = str(proc.info["name"] or "?")
                if self._is_ignored(name):
                    continue
                started = float(proc.info["create_time"] or time.time())
                if visible or os.name != "nt":
                    result[pid] = (name, started)
            except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
                continue
        return result

    def _is_ignored(self, name: str) -> bool:
        lowered = name.lower()
        if lowered in self._ignore:
            return True
        return any(lowered.startswith(prefix) for prefix in ("conhost", "dllhost", "runtimebroker"))
