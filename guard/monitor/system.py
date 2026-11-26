"""Boot / resume / shutdown / restart detection and machine health snapshots."""

from __future__ import annotations

import ctypes
import logging
import os
import platform
import signal
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

import psutil

from ..masking import esc
from ..statestore import StateStore

log = logging.getLogger(__name__)

RESUME_GAP_SECONDS = 90


class SystemMonitor(threading.Thread):
    def __init__(self, emit: Callable[[str, str], None], state: StateStore) -> None:
        super().__init__(name="system-monitor", daemon=True)
        self._emit = emit
        self._state = state
        self._stop = threading.Event()
        self._shutdown_done = False

    # -- lifecycle ----------------------------------------------------------
    def run(self) -> None:
        self._install_hooks()
        self._announce_start()
        last = time.monotonic()
        while not self._stop.wait(5.0):
            now = time.monotonic()
            if now - last > RESUME_GAP_SECONDS:
                self._emit("resume", f"⏰ <b>Resumed</b> after {int(now - last)}s of sleep")
                log.info("resume detected after %.0fs", now - last)
            last = now

    def stop(self) -> None:
        self._stop.set()

    def announce_exit(self) -> None:
        """Called by the manager while the queue is still open."""
        self._on_exit()

    def _announce_start(self) -> None:
        prev_hb = float(self._state.get("heartbeat_ts", 0.0) or 0.0)
        boot = psutil.boot_time()
        recorded_boot = float(self._state.get("boot_time", 0.0) or 0.0)
        unclean = bool(recorded_boot and abs(recorded_boot - boot) > 1)
        if unclean:
            self._emit("restart", "🔄 <b>Machine restarted</b> (previous session ended uncleanly)")
        else:
            self._emit("boot", f"🟢 <b>Guard started</b> on {esc(socket.gethostname())}")
        self._state.update(boot_time=boot, last_seen_ts=prev_hb)

    def _install_hooks(self) -> None:
        try:
            atexit_register(self._on_exit)
        except Exception:  # pragma: no cover
            pass
        if os.name == "nt":
            handler = ctypes.WINFUNCTYPE(  # type: ignore[attr-defined]
                ctypes.c_bool, ctypes.c_ulong
            )(self._ctrl_handler)
            self._win_handler = handler  # keep a reference alive
            ctypes.windll.kernel32.SetConsoleCtrlHandler(handler, True)  # type: ignore[attr-defined]
        elif threading.current_thread() is threading.main_thread():
            try:
                signal.signal(signal.SIGTERM, lambda *_: self._on_exit())
                signal.signal(signal.SIGINT, lambda *_: self._on_exit())
            except ValueError:  # pragma: no cover
                pass

    def _ctrl_handler(self, event: int) -> bool:
        # CTRL_CLOSE/LOGOFF/SHUTDOWN variants: emit synchronously, then exit.
        self._on_exit()
        return True

    def _on_exit(self) -> None:
        if self._shutdown_done:
            return
        self._shutdown_done = True
        try:
            self._emit("shutdown", "🔴 <b>Guard stopping</b> (shutdown/restart)")
        except Exception:  # pragma: no cover
            pass

    # -- health -------------------------------------------------------------
    @staticmethod
    def snapshot(watched_folders: int = 0) -> str:
        boot = datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc)
        uptime = datetime.now(timezone.utc) - boot
        battery = psutil.sensors_battery()
        if battery:
            if battery.power_plugged:
                power = "plugged ⚡"
            else:
                left = timedelta(seconds=int(battery.secsleft)) if battery.secsleft > 0 else "?"
                power = f"battery {battery.percent:.0f}% ({left} left)"
        else:
            power = "no battery"
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage(os.environ.get("SystemDrive", "C:\\") + os.sep
                                 if os.name == "nt" else "/")
        return (
            f"<b>Status</b> — {esc(socket.gethostname())}\n"
            f"OS: {esc(platform.system())} {esc(platform.release())}\n"
            f"Uptime: {str(uptime).split('.')[0]}\n"
            f"CPU: {psutil.cpu_percent(interval=0.4):.0f}% | RAM: {mem.percent:.0f}% "
            f"({mem.used // 1048576} / {mem.total // 1048576} MB)\n"
            f"Disk: {disk.percent:.0f}% used\n"
            f"Power: {esc(power)}\n"
            f"Guard PID: {os.getpid()}\n"
            f"Watch folders: {watched_folders}"
        )


def atexit_register(func: Callable[[], None]) -> None:
    import atexit
    atexit.register(func)
