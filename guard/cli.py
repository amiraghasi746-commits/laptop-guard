"""Local CLI: run the bot, unlock after a lockout, inspect state, verify audit chain."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import sys
import threading
import time

from . import instance, logging_setup, secretstore
from .audit import AuditLog
from .config import ConfigError, load_config
from .paths import DEFAULT_CONFIG, state_file
from .queue_store import EventQueue
from .statestore import StateStore


def _local_unlock() -> int:
    state = StateStore()
    state.unlock()
    audit = AuditLog()
    audit.append("unlock", via="local_cli")
    print("unlocked: sensitive commands enabled, failure streak reset")
    return 0


def _lock() -> int:
    StateStore().lock()
    AuditLog().append("lock", via="local_cli")
    print("locked")
    return 0


def _status() -> int:
    store = StateStore()
    state = store.snapshot()
    queue = EventQueue()
    beat = float(state.get("heartbeat_ts", 0) or 0)
    print(json.dumps({
        "locked": state.get("locked"),
        "fail_streak": state.get("fail_streak"),
        "backoff_seconds": store.lockout_remaining(),
        "heartbeat_age": round(time.time() - beat, 1) if beat else None,
        "queue": queue.count(),
        "chain_ok": state.get("chain_ok"),
    }, indent=2))
    queue.close()
    return 0


def _verify_audit() -> int:
    ok, bad_seq, detail = AuditLog().verify()
    print(("OK: " if ok else "BROKEN: ") + detail + (f" (at {bad_seq})" if bad_seq else ""))
    return 0 if ok else 2


def _init() -> int:
    target = DEFAULT_CONFIG
    if target.exists():
        print(f"exists: {target}")
        return 1
    shutil.copyfile(target.with_name("config.example.toml"), target)
    print(f"created {target} - edit the ids and folders, then run scripts/setup_secrets.py")
    return 0


def _run() -> int:
    logging_setup.setup()
    if not instance.acquire():
        print("another LaptopGuard instance already owns the bot")
        return 0
    try:
        config = load_config()
        secretstore.get(secretstore.BOT_TOKEN)
        secretstore.get(secretstore.PASSWORD_HASH)
        secretstore.get(secretstore.TOTP_SEED)
    except (ConfigError, secretstore.SecretError) as exc:
        print(f"startup blocked: {exc}", file=sys.stderr)
        return 1

    from .bot import Bot

    state = StateStore()
    audit = AuditLog()
    queue = EventQueue()
    bot = Bot(config, state, audit, queue)
    pid_file = state_file("guard.pid")
    pid_file.write_text(str(os.getpid()), encoding="utf-8")

    def _shutdown(*_args) -> None:
        bot.stop()

    signal.signal(signal.SIGTERM, _shutdown)
    if threading.current_thread() is threading.main_thread():
        try:
            signal.signal(signal.SIGINT, _shutdown)
        except ValueError:  # pragma: no cover
            pass

    try:
        bot.run()
    finally:
        bot.stop()
        bot.flush()
        bot.close()
        pid_file.unlink(missing_ok=True)
        queue.close()
        instance.release()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="guard", description="LaptopGuard control")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="start the bot (foreground)")
    sub.add_parser("unlock", help="clear lock + failure streak locally")
    sub.add_parser("lock", help="lock sensitive commands")
    sub.add_parser("status", help="print local state summary")
    sub.add_parser("verify-audit", help="verify the audit hash chain")
    sub.add_parser("init", help="create config/config.toml from the example")
    sub.add_parser("watchdog", help="one heartbeat/config check (scheduled task)")
    args = parser.parse_args(argv)

    match args.command:
        case "run":
            return _run()
        case "unlock":
            return _local_unlock()
        case "lock":
            return _lock()
        case "status":
            return _status()
        case "verify-audit":
            return _verify_audit()
        case "init":
            return _init()
        case "watchdog":
            from .watchdog import run_once
            return run_once()
    return 1


if __name__ == "__main__":
    sys.exit(main())
