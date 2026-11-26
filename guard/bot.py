"""Telegram control loop: strict whitelist, command dispatch, two-factor /image flow.

Single-threaded for updates (no FSM races). Outbound events go through a local
queue that a separate thread drains, so network loss never blocks the monitors.
"""

from __future__ import annotations

import html
import logging
import os
import threading
import time
from dataclasses import dataclass
from datetime import datetime

import psutil

from . import APP_NAME, camera, secretstore
from .audit import AuditLog
from .auth import Auth
from .config import Config
from .masking import esc, mask, mask_path
from .monitor.manager import MonitorManager
from .monitor.system import SystemMonitor
from .queue_store import EventQueue
from .ratelimit import RateLimiter
from .statestore import StateStore
from .telegram_api import NetworkError, TelegramClient, TelegramError

log = logging.getLogger(__name__)

POLL_TIMEOUT = 8
FORCE_REPLY = {"force_reply": True, "selective": True}
# Telegram errors that will never succeed on retry (bad token, bad chat, too long)
_PERMANENT_ERRORS = {400, 401, 403, 404, 413}


@dataclass
class Session:
    step: str
    deadline: float
    chat_id: int
    prompt_id: int | None = None


class Bot:
    def __init__(self, config: Config, state: StateStore, audit: AuditLog,
                 queue: EventQueue) -> None:
        self.config = config
        self.state = state
        self.audit = audit
        self.queue = queue
        token = secretstore.get(secretstore.BOT_TOKEN) or ""
        self.client = TelegramClient(token, poll_timeout=POLL_TIMEOUT)
        self.limiter = RateLimiter(config.rate_limit_per_minute,
                                   config.sensitive_limit_count,
                                   config.sensitive_limit_window_seconds)
        self.auth = Auth(state, audit, alert=self.alert)
        self.sessions: dict[int, Session] = {}
        self.chat_id = config.allowed_chat_id
        self.user_id = config.allowed_user_id
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._update_offset = 0
        self._monitors: MonitorManager | None = None
        self._sender: threading.Thread | None = None

    # -- outbound -----------------------------------------------------------
    def emit(self, kind: str, text: str) -> None:
        try:
            self.queue.push(text)
        except Exception:  # pragma: no cover - disk trouble
            log.exception("queue push failed for %s", kind)
        self._wake.set()

    def alert(self, text: str) -> None:
        """Security alerts bypass the queue delay but fall back to it when offline."""
        payload = f"⚠️ {text}"
        try:
            self.client.send_message(self.chat_id, payload)
            self.audit.append("alert_sent", direct=True)
        except (NetworkError, TelegramError):
            self.audit.append("alert_sent", direct=False)
            self.emit("alert", payload)

    def reply(self, text: str, chat_id: int | None = None, **kwargs) -> int | None:
        try:
            return self.client.send_message(chat_id or self.chat_id, text, **kwargs)
        except TelegramError as exc:
            log.warning("send failed: %s", exc)
            return None

    def _sender_loop(self) -> None:
        delay = 3.0
        while not self._stop.is_set():
            batch = self.queue.fetch(10)
            if not batch:
                self._wake.wait(5.0)
                self._wake.clear()
                continue
            delivered: list[int] = []
            for event in batch:
                try:
                    self.client.send_message(self.chat_id, event.text)
                    delivered.append(event.rowid)
                    delay = 3.0
                except NetworkError:
                    log.warning("offline, %d event(s) kept in queue", len(batch) - len(delivered))
                    break
                except TelegramError as exc:
                    if exc.code in _PERMANENT_ERRORS:
                        log.warning("event dropped (%s)", exc)
                        delivered.append(event.rowid)
                    else:
                        log.warning("telegram %s, keeping event queued", exc.code)
                        break
            self.queue.delete(delivered)
            if delivered:
                self.queue.prune(self.config.queue_max_rows, self.config.queue_max_age_hours)
            else:
                self._stop.wait(delay)
                delay = min(delay * 2, 60.0)

    # -- lifecycle ----------------------------------------------------------
    def run(self) -> None:
        self._drain_telegram_backlog()
        self._audit_startup()
        self._sender = threading.Thread(target=self._sender_loop, name="sender", daemon=True)
        self._sender.start()
        queue_size = self.queue.count()

        self._monitors = MonitorManager(self.config, self.state, os.getpid(), self.emit)
        self._monitors.start()
        camera.sweep_orphans()

        if queue_size:
            log.info("replaying %d queued event(s)", queue_size)

        while not self._stop.is_set():
            self._expire_sessions()
            try:
                updates = self.client.get_updates(self._update_offset)
            except NetworkError:
                self._stop.wait(5)
                continue
            except TelegramError as exc:
                if exc.code == 401:
                    log.error("bot token rejected: %s", exc)
                    self._stop.wait(30)
                else:
                    self._stop.wait(5)
                continue
            for update in updates:
                self._update_offset = max(self._update_offset,
                                          int(update.get("update_id", 0)) + 1)
                self.state.set("update_offset", self._update_offset)
                try:
                    self._on_update(update)
                except Exception:  # pragma: no cover
                    log.exception("update handling failed")
                    self.reply("❌ internal error, see laptop log")

    def stop(self) -> None:
        if self._stop.is_set():
            return
        self._stop.set()
        if self._monitors:
            self._monitors.stop()
        self._wake.set()

    def flush(self, budget: float = 4.0) -> None:
        """Best-effort synchronous drain, so shutdown events are not lost."""
        deadline = time.monotonic() + budget
        while time.monotonic() < deadline:
            batch = self.queue.fetch(5)
            if not batch:
                return
            for event in batch:
                try:
                    self.client.send_message(self.chat_id, event.text)
                except (NetworkError, TelegramError):
                    return
                self.queue.delete([event.rowid])

    def close(self) -> None:
        self.client.close()

    def _drain_telegram_backlog(self) -> None:
        try:
            pending = self.client.call("getUpdates", offset=-1, limit=1)
            if pending:
                self._update_offset = int(pending[-1]["update_id"]) + 1
        except (TelegramError, NetworkError):
            self._update_offset = int(self.state.get("update_offset", 0) or 0)

    def _audit_startup(self) -> None:
        ok, bad_seq, detail = self.audit.verify()
        self.state.update(chain_ok=ok, chain_detail=detail)
        self.audit.append("startup", pid=os.getpid(), chain_ok=ok)
        if not ok:
            self.alert(f"Audit chain broken at record {bad_seq} ({detail}) — investigate now")

    # -- inbound ------------------------------------------------------------
    def _on_update(self, update: dict) -> None:
        message = update.get("message")
        if not isinstance(message, dict):
            return
        chat = message.get("chat", {})
        sender = message.get("from", {})
        if not self._authorised(chat, sender):
            self.audit.append("unauthorized", user=sender.get("id"),
                              chat=chat.get("id"), name=sender.get("username", ""))
            return

        text = (message.get("text") or "").strip()
        if not text:
            return
        if text.startswith("/"):
            self._on_command(text, message)
        else:
            self._on_secret_input(text, message)

    def _authorised(self, chat: dict, sender: dict) -> bool:
        return (int(chat.get("id", 0)) == self.chat_id
                and int(sender.get("id", 0)) == self.user_id
                and chat.get("type") == "private")

    def _on_command(self, text: str, message: dict) -> None:
        allowed, retry = self.limiter.check_general()
        command = text.split()[0].split("@")[0].lower()
        self.audit.append("command", cmd=command)
        if not allowed:
            self.reply(f"⏳ Rate limit, retry in {retry}s")
            return
        if self.sessions:
            self._cancel_session(oldest=True, note="")
        handler = {
            "/start": self._cmd_help,
            "/help": self._cmd_help,
            "/status": self._cmd_status,
            "/apps": self._cmd_apps,
            "/lock": self._cmd_lock,
            "/image": self._cmd_image,
        }.get(command)
        if handler is None:
            self.reply("Unknown command. /help")
            return
        handler(message)

    def _on_secret_input(self, text: str, message: dict) -> None:
        session = self.sessions.get(self.chat_id)
        if not session:
            return
        if time.monotonic() > session.deadline:
            self._expire_sessions()
            return
        msg_id = int(message["message_id"])
        if not self.client.delete_message(self.chat_id, msg_id):
            self.reply("⚠️ Could not delete your last message — it stays in chat history.")
        if session.step == "password":
            self._step_password(text, session)
        elif session.step == "totp":
            self._step_totp(text, session)

    # -- commands -----------------------------------------------------------
    def _cmd_help(self, message: dict) -> None:
        self.reply(
            "<b>LaptopGuard</b>\n"
            "/status — machine health\n"
            "/apps — top processes\n"
            "/image — webcam (password + TOTP)\n"
            "/lock — block all sensitive commands"
        )

    def _cmd_status(self, message: dict) -> None:
        c = self.config
        chain_ok, bad_seq, detail = self.audit.verify()
        self.state.update(chain_ok=chain_ok, chain_detail=detail)
        chain_status = "ok" if chain_ok else f"❌ BROKEN at record {bad_seq}"
        lock_state = "🔒 locked" if self.state.locked else "🔓 open"
        body = SystemMonitor.snapshot(watched_folders=len(c.watch_folders))
        self.reply(
            f"{body}\n"
            f"Lock state: {lock_state}\n"
            f"Failures: {self.state.get('fail_streak', 0)} "
            f"(backoff {self.state.lockout_remaining()}s)\n"
            f"Audit chain: {chain_status}\n"
            f"Queue: {self.queue.count()} pending\n"
            f"Config: <code>{c.fingerprint()[:12]}</code>"
        )

    def _cmd_apps(self, message: dict) -> None:
        first: dict[int, float] = {}
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                proc.cpu_percent(None)
                first[int(proc.info["pid"])] = 0.0
            except (psutil.Error, ValueError):
                continue
        time.sleep(0.5)
        rows = []
        for proc in psutil.process_iter(["pid", "name", "memory_percent", "username"]):
            try:
                pid = int(proc.info["pid"])
                cpu = proc.cpu_percent(None)
                mem = float(proc.info["memory_percent"] or 0.0)
                if pid in first:
                    rows.append((cpu, mem, str(proc.info["name"] or "?")))
            except (psutil.Error, ValueError):
                continue
        rows.sort(reverse=True)
        lines = [f"· {esc(name)} — {cpu:.0f}% CPU, {mem:.1f}% RAM"
                 for cpu, mem, name in rows[:12]]
        self.reply("<b>Top processes</b>\n" + ("\n".join(lines) or "none"))

    def _cmd_lock(self, message: dict) -> None:
        self._cancel_session(oldest=True, note="")
        self.state.lock()
        self.audit.append("lock", via="telegram")
        self.reply("🔒 <b>Locked.</b> Sensitive commands disabled until a local unlock.")

    def _cmd_image(self, message: dict) -> None:
        blocked = self.auth.blocked_reason()
        if blocked:
            self.reply(f"🔒 {esc(blocked)}\nUnlock locally: <code>python -m guard.cli unlock</code>")
            return
        allowed, retry = self.limiter.check_sensitive()
        if not allowed:
            self.reply(f"⏳ Too many captures, retry in {retry}s")
            return

        session = Session("password", time.monotonic() + self.config.step_timeout_seconds,
                          self.chat_id)
        self.sessions[self.chat_id] = session
        session.prompt_id = self.reply(
            "🔑 Send the <b>password</b> (60s).",
            markup=FORCE_REPLY,
        )
        self.audit.append("image_request")

    # -- auth steps ---------------------------------------------------------
    def _step_password(self, candidate: str, session: Session) -> None:
        session.deadline = time.monotonic() + self.config.step_timeout_seconds
        self.audit.append("password_attempt")
        if not self.auth.verify_password(candidate):
            streak, wait = self.auth.fail("bad password")
            if self.state.locked:
                self.sessions.pop(self.chat_id, None)
                self.reply(f"❌ Wrong password. Locked after {streak} failures ({wait}s backoff).")
                return
            self._delete_prompt(session)
            session.prompt_id = self.reply(
                f"❌ Wrong password ({streak}/3). Try again (60s).", markup=FORCE_REPLY
            )
            return

        self._delete_prompt(session)
        session.step = "totp"
        session.prompt_id = self.reply("📲 Send the <b>6-digit TOTP code</b> (60s).",
                                       markup=FORCE_REPLY)
        self.audit.append("password_ok")

    def _step_totp(self, candidate: str, session: Session) -> None:
        session.deadline = time.monotonic() + self.config.step_timeout_seconds
        ok, reason = self.auth.verify_totp(candidate)
        if not ok:
            streak, wait = self.auth.fail(f"totp {reason}")
            if self.state.locked:
                self.sessions.pop(self.chat_id, None)
                self.reply(f"❌ Code rejected ({reason}). Locked after {streak} failures.")
                return
            self._delete_prompt(session)
            session.prompt_id = self.reply(
                f"❌ Code rejected ({reason}, {streak}/3). Try again (60s).", markup=FORCE_REPLY
            )
            return

        self._delete_prompt(session)
        self.sessions.pop(self.chat_id, None)
        self.auth.succeed()
        self.audit.append("image_capture")
        self._capture_and_send()

    def _capture_and_send(self) -> None:
        started = time.monotonic()
        try:
            shot = camera.capture(
                index=self.config.camera_index,
                warmup_frames=self.config.camera_warmup_frames,
                timeout_seconds=self.config.camera_timeout_seconds,
                max_width=self.config.image_max_width,
            )
        except Exception as exc:
            log.warning("capture failed: %s", exc)
            self.audit.append("image_failed", error=str(exc))
            self.reply(f"📷 Capture failed: {esc(str(exc))}")
            return
        try:
            stamp = datetime.now().strftime("%H:%M:%S")
            self.client.send_photo(self.chat_id, shot, f"📷 {stamp} · {APP_NAME}")
            self.audit.append("image_sent", bytes=shot.stat().st_size,
                              ms=int((time.monotonic() - started) * 1000))
        except (TelegramError, NetworkError, OSError) as exc:
            self.audit.append("image_send_failed", error=str(exc))
            self.reply(f"📷 captured but send failed: {esc(str(exc))}")
        finally:
            camera.secure_delete(shot)

    # -- session helpers ----------------------------------------------------
    def _delete_prompt(self, session: Session) -> None:
        if session.prompt_id:
            self.client.delete_message(self.chat_id, session.prompt_id)
            session.prompt_id = None

    def _expire_sessions(self) -> None:
        for chat, session in list(self.sessions.items()):
            if time.monotonic() <= session.deadline:
                continue
            self.sessions.pop(chat, None)
            self._delete_prompt(session)
            self.audit.append("session_expired", step=session.step)
            self.reply("⏱ Session expired, start again with /image", chat_id=chat)

    def _cancel_session(self, oldest: bool, note: str) -> None:
        for chat, session in list(self.sessions.items()):
            self.sessions.pop(chat, None)
            self._delete_prompt(session)
            self.audit.append("session_cancelled", step=session.step)
        if note:
            self.reply(note)

    # -- misc ---------------------------------------------------------------
    def masked(self, text: str) -> str:
        return esc(mask(text))

    def path_preview(self, raw: str) -> str:
        return html.escape(mask_path(raw))
