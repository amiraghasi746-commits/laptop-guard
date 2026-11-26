"""Filesystem locations, kept in one place so nothing writes to CWD by accident."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from . import APP_NAME

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = PROJECT_ROOT / "config" / "config.toml"


def state_dir() -> Path:
    """Per-user writable directory for state, queue, logs and audit data."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        path = base / "LaptopGuard"
    else:
        base = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
        path = base / APP_NAME
    path.mkdir(parents=True, exist_ok=True)
    harden_dir(path)
    return path


def state_file(name: str) -> Path:
    return state_dir() / name


def harden_dir(path: Path) -> None:
    """Owner-only on POSIX. On Windows the per-user profile already inherits a
    user-only ACL, so the extra work is skipped (documented as a residual risk)."""
    if sys.platform == "win32":
        return
    try:
        os.chmod(path, stat.S_IRWXU)
    except OSError:
        pass


def harden_file(path: Path) -> None:
    if sys.platform == "win32":
        return
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
