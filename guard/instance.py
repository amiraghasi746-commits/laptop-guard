"""Single-instance guard: a second bot process must not fight over getUpdates."""

from __future__ import annotations

import os

from pathlib import Path

from .paths import state_file

_handle = None
_fh = None


def acquire(name: str = "LaptopGuard-singleton") -> bool:
    global _handle, _fh
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        _handle = kernel32.CreateMutexW(None, False, f"Local\\{name}")
        if not _handle:
            return False
        return kernel32.GetLastError() != 183  # ERROR_ALREADY_EXISTS
    try:
        import fcntl
    except ImportError:  # pragma: no cover
        return True
    lock_path: Path = state_file("guard.lock")
    _fh = lock_path.open("a+")
    try:
        fcntl.flock(_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def release() -> None:
    global _handle, _fh
    if _fh is not None:
        try:
            _fh.close()
        finally:
            _fh = None
    _handle = None
