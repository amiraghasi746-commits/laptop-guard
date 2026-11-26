"""Watchdog-based file monitor. Only file names and masked paths leave the host."""

from __future__ import annotations

import fnmatch
import logging
import os
import threading
import time
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from ..masking import esc, mask_path

log = logging.getLogger(__name__)

_DEBOUNCE_SECONDS = 2.0
_SKIP_SUFFIXES = (".tmp", ".part", ".crdownload", ".swp", ".swx", ".lock")
_SKIP_PREFIXES = ("~$", ".~lock", "~WRL")

ICONS = {
    "opened": "📄",
    "modified": "✏️",
    "deleted": "🗑️",
    "moved": "📦",
}


class _Handler(FileSystemEventHandler):
    def __init__(self, emit: Callable[[str, str], None], globs: tuple[str, ...],
                 label: str) -> None:
        self._emit = emit
        self._globs = globs
        self._label = label
        self._last: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()

    # watchdog callbacks
    def on_created(self, event: FileSystemEvent) -> None:
        self._handle("opened", event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._handle("modified", event)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._handle("deleted", event)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._handle("moved", event)

    # internals
    def _handle(self, kind: str, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        path = str(getattr(event, "dest_path", "") or event.src_path)
        if self._ignored(path):
            return
        if not self._debounced(kind, path):
            return
        self._emit(kind, self._format(kind, path, event))

    def _format(self, kind: str, path: str, event: FileSystemEvent) -> str:
        name = esc(Path(path).name)
        shown = esc(mask_path(path))
        icon = ICONS.get(kind, "•")
        if kind == "moved":
            source = Path(str(event.src_path)).name
            return f"{icon} <b>File moved</b> → {name}\n<code>{shown}</code>\n({esc(source)})"
        size = ""
        if kind in {"opened", "modified"}:
            try:
                size = f"\n{os.path.getsize(path) / 1024:.0f} KB"
            except OSError:
                size = ""
        return f"{icon} <b>File {kind}</b>: {name}\n<code>{shown}</code>{size}"

    def _ignored(self, path: str) -> bool:
        name = Path(path).name
        if name.startswith(_SKIP_PREFIXES) or name.endswith(_SKIP_SUFFIXES):
            return True
        if name.startswith("."):
            return True
        return any(
            fnmatch.fnmatch(name.lower(), g.lower()) or fnmatch.fnmatch(path.lower(), g.lower())
            for g in self._globs
        )

    def _debounced(self, kind: str, path: str) -> bool:
        key = (kind, path.lower())
        now = time.monotonic()
        with self._lock:
            if now - self._last.get(key, 0.0) < _DEBOUNCE_SECONDS:
                return False
            self._last[key] = now
            if len(self._last) > 4000:
                cutoff = now - 60
                self._last = {k: v for k, v in self._last.items() if v > cutoff}
        return True


class FileMonitor:
    def __init__(self, emit: Callable[[str, str], None], globs: tuple[str, ...]) -> None:
        self._emit = emit
        self._globs = globs
        self._observer: Observer | None = None

    def start(self, folders: tuple[tuple[str, bool], ...]) -> int:
        self.stop()
        observer = Observer()
        count = 0
        for raw_path, recursive in folders:
            path = Path(raw_path)
            if not path.is_dir():
                log.warning("watch folder missing, skipped: %s", path)
                continue
            observer.schedule(_Handler(self._emit, self._globs, str(path)),
                              str(path), recursive=recursive)
            count += 1
        if count:
            observer.daemon = True
            observer.start()
        self._observer = observer
        return count

    def stop(self) -> None:
        if self._observer:
            try:
                self._observer.stop()
                self._observer.join(timeout=5)
            except RuntimeError:
                pass
            self._observer = None
