"""Out-of-process watchdog, meant to run from Task Scheduler every 5 minutes.

It alerts if the guard's heartbeat is stale, if the config fingerprint changed, or
if the audit chain no longer verifies. Alerts are de-duplicated by a cooldown.
"""

from __future__ import annotations

import logging
import time

import psutil

from . import logging_setup, secretstore
from .audit import AuditLog
from .config import ConfigError, load_config
from .statestore import StateStore
from .telegram_api import NetworkError, TelegramClient, TelegramError

log = logging.getLogger(__name__)

ALERT_COOLDOWN = 1800
ALERT_MARKER = "watchdog_alert_ts"


def run_once() -> int:
    logging_setup.setup()
    state = StateStore()
    try:
        config = load_config()
    except ConfigError as exc:
        log.error("watchdog: bad config: %s", exc)
        return 1

    problems: list[str] = []
    last_beat = float(state.get("heartbeat_ts", 0.0) or 0.0)
    age = time.time() - last_beat
    if age > config.heartbeat_stale_seconds:
        problems.append(f"bot silent for {int(age)}s (pid file: {_pid_state()})")

    recorded = str(state.get("config_fingerprint", ""))
    if recorded and recorded != config.fingerprint():
        problems.append("config fingerprint changed without a clean reload")

    ok, bad_seq, detail = AuditLog().verify()
    if not ok:
        problems.append(f"audit chain broken at {bad_seq} ({detail})")

    if not problems:
        log.info("watchdog: healthy (beat %.0fs ago)", age)
        return 0

    now = time.time()
    if now - float(state.get(ALERT_MARKER, 0.0) or 0.0) < ALERT_COOLDOWN:
        log.info("watchdog: %s (alert suppressed)", "; ".join(problems))
        return 0

    text = "🛑 <b>Watchdog alert</b>\n" + "\n".join(f"· {p}" for p in problems)
    try:
        client = TelegramClient(secretstore.get(secretstore.BOT_TOKEN) or "")
        client.send_message(config.allowed_chat_id, text)
        client.close()
        state.set(ALERT_MARKER, now)
    except (secretstore.SecretError, TelegramError, NetworkError) as exc:
        log.error("watchdog alert failed: %s", exc)
        return 2
    return 0


def _pid_state() -> str:
    from .paths import state_file

    pid_file = state_file("guard.pid")
    if not pid_file.exists():
        return "missing"
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return "unreadable"
    return f"{pid} {'alive' if psutil.pid_exists(pid) else 'dead'}"
