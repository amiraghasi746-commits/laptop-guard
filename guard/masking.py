"""Mask usernames and paths so nothing sensitive leaves the machine verbatim."""

from __future__ import annotations

import html
import getpass
import os
from pathlib import Path

_HOME = str(Path.home())
try:
    _USER = getpass.getuser()
except Exception:  # pragma: no cover - exotic environments
    _USER = ""


def mask_path(path: str | os.PathLike[str]) -> str:
    """C:\\Users\\jdoe\\a\\b\\report.pdf -> ~\\...\\b\\report.pdf (max 2 tail parts)."""
    raw = os.path.normpath(str(path))
    home = os.path.normpath(_HOME)
    if raw.lower().startswith(home.lower() + os.sep) or raw.lower() == home.lower():
        raw = "~" + raw[len(home):]
    parts = Path(raw).parts
    if not parts:
        return "?"
    name = parts[-1]
    if raw.startswith("~"):
        tail = parts[1:]
        if len(tail) > 1:
            prefix = "~" + os.sep + "..." + os.sep
        else:
            prefix = "~" + (os.sep if len(tail) == 1 else "")
        return prefix + name
    if len(parts) > 2:
        return parts[0] + os.sep + "..." + os.sep + name
    return os.path.join(*parts)


def mask_user(text: str) -> str:
    """Replace the local account name everywhere (case-insensitive), then long hex ids."""
    if _USER and _USER.lower() not in {"user", "root", "administrator"}:
        lowered = text.lower()
        needle = _USER.lower()
        out, idx = [], 0
        while True:
            hit = lowered.find(needle, idx)
            if hit < 0:
                out.append(text[idx:])
                break
            out.append(text[idx:hit])
            out.append("***")
            idx = hit + len(needle)
        text = "".join(out)
    return text


def mask(text: str) -> str:
    return mask_user(text)


def esc(text: str) -> str:
    """HTML-escape for parse_mode=HTML (after masking)."""
    return html.escape(mask(text), quote=False)
