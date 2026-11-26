"""Typed config loading. Strict by design: unknown keys and bad values fail closed."""

from __future__ import annotations

import hashlib
import json
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .paths import DEFAULT_CONFIG


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class WatchFolder:
    path: Path
    recursive: bool = True


@dataclass(frozen=True)
class Config:
    allowed_user_id: int
    allowed_chat_id: int
    watch_folders: tuple[WatchFolder, ...]
    ignore_globs: tuple[str, ...] = ()
    ignore_processes: tuple[str, ...] = ()
    process_poll_seconds: float = 2.0
    min_process_lifetime_seconds: float = 3.0
    heartbeat_seconds: float = 20.0
    heartbeat_stale_seconds: float = 180.0
    config_reload_seconds: float = 30.0
    queue_max_rows: int = 5000
    queue_max_age_hours: int = 72
    rate_limit_per_minute: int = 30
    sensitive_limit_count: int = 5
    sensitive_limit_window_seconds: int = 600
    step_timeout_seconds: int = 60
    camera_index: int = 0
    camera_warmup_frames: int = 8
    camera_timeout_seconds: int = 15
    image_max_width: int = 1280
    audit_file: str = "audit.log.jsonl"
    queue_file: str = "queue.sqlite3"
    state_file: str = "state.json"
    source_path: Path = field(default=DEFAULT_CONFIG)

    def fingerprint(self) -> str:
        """Stable hash of the security-relevant config (used for tamper alerts)."""
        payload = {
            "u": self.allowed_user_id,
            "c": self.allowed_chat_id,
            "w": [[str(w.path).lower(), w.recursive] for w in self.watch_folders],
            "ig": list(self.ignore_globs),
            "ip": list(self.ignore_processes),
            "cam": self.camera_index,
            "rl": [self.rate_limit_per_minute, self.sensitive_limit_count,
                   self.sensitive_limit_window_seconds],
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


_ALLOWED_KEYS = {
    ("telegram", "allowed_user_id"), ("telegram", "allowed_chat_id"),
    ("monitor", "process_poll_seconds"), ("monitor", "min_process_lifetime_seconds"),
    ("monitor", "ignore_processes"),
    ("files", "ignore_globs"),
    ("runtime", "heartbeat_seconds"), ("runtime", "heartbeat_stale_seconds"),
    ("runtime", "config_reload_seconds"), ("runtime", "queue_max_rows"),
    ("runtime", "queue_max_age_hours"),
    ("security", "rate_limit_per_minute"), ("security", "sensitive_limit_count"),
    ("security", "sensitive_limit_window_seconds"), ("security", "step_timeout_seconds"),
    ("camera", "index"), ("camera", "warmup_frames"), ("camera", "timeout_seconds"),
    ("camera", "max_width"),
}


def _section(raw: dict[str, Any], name: str) -> dict[str, Any]:
    value = raw.get(name, {})
    if not isinstance(value, dict):
        raise ConfigError(f"[{name}] must be a table")
    return value


def _check_unknown(raw: dict[str, Any]) -> None:
    for section, value in raw.items():
        if not isinstance(value, dict) and section != "folders":
            raise ConfigError(f"top-level {section!r} must be a table")
        if section in {"telegram", "monitor", "files", "runtime", "security", "camera"}:
            for key in value:
                if (section, key) not in _ALLOWED_KEYS:
                    raise ConfigError(f"unknown key {section}.{key}")


def _int(raw: dict[str, Any], key: str, default: int, lo: int, hi: int) -> int:
    val = raw.get(key, default)
    if isinstance(val, bool) or not isinstance(val, int) or not lo <= val <= hi:
        raise ConfigError(f"{key} must be an int in [{lo}, {hi}]")
    return val


def _float(raw: dict[str, Any], key: str, default: float, lo: float, hi: float) -> float:
    val = raw.get(key, default)
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not lo <= val <= hi:
        raise ConfigError(f"{key} must be a number in [{lo}, {hi}]")
    return float(val)


def _str_tuple(raw: dict[str, Any], key: str) -> tuple[str, ...]:
    val = raw.get(key, [])
    if not isinstance(val, list) or any(not isinstance(x, str) for x in val):
        raise ConfigError(f"{key} must be a list of strings")
    return tuple(val)


def load_config(path: Path | str | None = None) -> Config:
    cfg_path = Path(path) if path else DEFAULT_CONFIG
    if not cfg_path.is_file():
        raise ConfigError(f"config not found: {cfg_path} (copy config/config.example.toml)")
    try:
        with cfg_path.open("rb") as fh:
            raw = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML: {exc}") from exc

    _check_unknown(raw)
    tg = _section(raw, "telegram")
    mon = _section(raw, "monitor")
    files = _section(raw, "files")
    rt = _section(raw, "runtime")
    sec = _section(raw, "security")
    cam = _section(raw, "camera")

    user_id = tg.get("allowed_user_id")
    chat_id = tg.get("allowed_chat_id")
    if not isinstance(user_id, int) or user_id <= 0:
        raise ConfigError("telegram.allowed_user_id must be a positive int")
    if not isinstance(chat_id, int) or chat_id == 0:
        raise ConfigError("telegram.allowed_chat_id must be a non-zero int")

    folders_raw = raw.get("folders", [])
    if not isinstance(folders_raw, list) or not folders_raw:
        raise ConfigError("at least one [[folders]] entry is required")
    folders: list[WatchFolder] = []
    for entry in folders_raw:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ConfigError("each [[folders]] needs a string path")
        folder_path = Path(os.path.expandvars(entry["path"])).expanduser()
        if not folder_path.is_dir():
            raise ConfigError(f"watch folder does not exist: {folder_path}")
        folders.append(WatchFolder(folder_path, bool(entry.get("recursive", True))))

    return Config(
        allowed_user_id=user_id,
        allowed_chat_id=chat_id,
        watch_folders=tuple(folders),
        ignore_globs=_str_tuple(files, "ignore_globs"),
        ignore_processes=tuple(x.lower() for x in _str_tuple(mon, "ignore_processes")),
        process_poll_seconds=_float(mon, "process_poll_seconds", 2.0, 0.5, 60),
        min_process_lifetime_seconds=_float(mon, "min_process_lifetime_seconds", 3.0, 0.0, 600),
        heartbeat_seconds=_float(rt, "heartbeat_seconds", 20.0, 5, 300),
        heartbeat_stale_seconds=_float(rt, "heartbeat_stale_seconds", 180.0, 30, 3600),
        config_reload_seconds=_float(rt, "config_reload_seconds", 30.0, 10, 600),
        queue_max_rows=_int(rt, "queue_max_rows", 5000, 100, 100_000),
        queue_max_age_hours=_int(rt, "queue_max_age_hours", 72, 1, 720),
        rate_limit_per_minute=_int(sec, "rate_limit_per_minute", 30, 1, 600),
        sensitive_limit_count=_int(sec, "sensitive_limit_count", 5, 1, 100),
        sensitive_limit_window_seconds=_int(sec, "sensitive_limit_window_seconds", 600, 30, 86400),
        step_timeout_seconds=_int(sec, "step_timeout_seconds", 60, 15, 300),
        camera_index=_int(cam, "index", 0, 0, 8),
        camera_warmup_frames=_int(cam, "warmup_frames", 8, 0, 60),
        camera_timeout_seconds=_int(cam, "timeout_seconds", 15, 3, 60),
        image_max_width=_int(cam, "max_width", 1280, 320, 4096),
        source_path=cfg_path,
    )
