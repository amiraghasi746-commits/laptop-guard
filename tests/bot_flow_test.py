"""End-to-end FSM test with a fake Telegram transport and fake camera."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

_scratch = tempfile.mkdtemp(prefix="guard-flow-")
os.environ["LOCALAPPDATA"] = _scratch
os.environ["XDG_STATE_HOME"] = _scratch

import pyotp  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402

from guard import bot as bot_mod  # noqa: E402
from guard import camera, secretstore  # noqa: E402

secretstore.SERVICE = "laptop-guard-test"  # keep production secrets untouched

from guard.audit import AuditLog  # noqa: E402
from guard.config import load_config  # noqa: E402
from guard.queue_store import EventQueue  # noqa: E402
from guard.statestore import StateStore  # noqa: E402

USER_ID = 4242
CHAT_ID = 4242
PASSWORD = "correct-horse-battery"
SEED = pyotp.random_base32()
failures: list[str] = []


def check(name: str, condition: bool) -> None:
    print(("PASS " if condition else "FAIL ") + name)
    if not condition:
        failures.append(name)


class FakeClient:
    instances: list["FakeClient"] = []

    def __init__(self, token: str, poll_timeout: int = 25) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.updates: list[dict] = []
        self._offsets: list[int] = []
        self.offline = False
        FakeClient.instances.append(self)

    def call(self, method, attempt=1, **params):
        self.calls.append((method, params))
        return []

    def get_updates(self, offset: int) -> list[dict]:
        self._offsets.append(offset)
        batch, self.updates = self.updates, []
        return batch

    def send_message(self, chat_id, text, **kwargs):
        self.calls.append(("sendMessage", {"chat_id": chat_id, "text": text, **kwargs}))
        return len(self.calls)

    def send_photo(self, chat_id, path, caption=""):
        self.calls.append(("sendPhoto", {"chat_id": chat_id, "path": str(path),
                                         "exists": Path(path).exists()}))
        return None

    def delete_message(self, chat_id, message_id):
        self.calls.append(("deleteMessage", {"chat_id": chat_id, "message_id": message_id}))

    def close(self):
        pass

    def texts(self) -> str:
        return "\n".join(p.get("text", "") for m, p in self.calls if m == "sendMessage")

    def messages(self):
        return [p for m, p in self.calls if m == "sendMessage"]


def msg(text: str, msg_id: int, user_id: int = USER_ID) -> dict:
    return {"update_id": msg_id, "message": {
        "message_id": msg_id, "text": text,
        "chat": {"id": CHAT_ID, "type": "private"}, "from": {"id": user_id, "username": "me"},
    }}


def feed(bot, text: str, msg_id: int, user_id: int = USER_ID) -> None:
    bot._on_update({"update_id": msg_id, "message": {
        "message_id": msg_id, "text": text,
        "chat": {"id": CHAT_ID, "type": "private"}, "from": {"id": user_id, "username": "me"},
    }})


def _cleanup() -> None:
    for key in (secretstore.BOT_TOKEN, secretstore.PASSWORD_HASH,
                secretstore.TOTP_SEED, secretstore.AUDIT_KEY):
        secretstore.delete(key)


def main() -> int:
    bot_mod.TelegramClient = FakeClient  # type: ignore[assignment]
    secretstore.set(secretstore.BOT_TOKEN, "1:x")
    secretstore.set(secretstore.PASSWORD_HASH, PasswordHasher().hash(PASSWORD))
    secretstore.set(secretstore.TOTP_SEED, SEED)
    secretstore.ensure_audit_key()

    fake_shot = Path(_scratch) / "shot.jpg"
    fake_shot.write_bytes(b"jpeg-bytes")

    def fake_capture(**_kwargs) -> Path:
        target = fake_shot.with_name("shot-live.jpg")
        target.write_bytes(b"jpeg-bytes")
        return target

    camera.capture = fake_capture  # type: ignore[assignment]

    cfg_path = Path(_scratch) / "config.toml"
    cfg_path.write_text(
        "[telegram]\n"
        f"allowed_user_id = {USER_ID}\nallowed_chat_id = {CHAT_ID}\n"
        "[security]\nrate_limit_per_minute = 500\nsensitive_limit_count = 100\n"
        "sensitive_limit_window_seconds = 60\nstep_timeout_seconds = 60\n"
        f'[[folders]]\npath = "{Path(_scratch).as_posix()}"\n',
        encoding="utf-8",
    )
    config = load_config(cfg_path)

    state = StateStore("flow-state.json")
    audit = AuditLog("flow-audit.jsonl")
    queue = EventQueue("flow-queue.sqlite3")
    bot = bot_mod.Bot(config, state, audit, queue)
    client = FakeClient.instances[-1]

    # whitelist
    feed(bot, "/status", 1, user_id=999)
    check("stranger ignored", len(client.messages()) == 0)
    check("stranger audited", any(r["event"] == "unauthorized" for r in audit.tail(5)))

    # read-only commands
    feed(bot, "/status", 2)
    check("status answers", "Status" in client.texts() and "Audit chain" in client.texts())
    feed(bot, "/apps", 3)
    check("apps answers", "Top processes" in client.texts())

    # wrong password x1 -> still open
    feed(bot, "/image", 4)
    check("image asks password", "password" in client.texts().lower())
    feed(bot, "wrong-password", 5)
    check("wrong password reported", "Wrong password (1/3)" in client.texts())
    check("clear chat: user message deleted",
          any(m == "deleteMessage" and p.get("message_id") == 5 for m, p in client.calls))

    # two more failures -> lock
    feed(bot, "wrong-again", 6)
    feed(bot, "wrong-again", 7)
    check("third failure locks", state.locked)
    check("lock alert sent", "Sensitive commands locked" in client.texts())
    feed(bot, "/image", 8)
    check("locked image refused", "locked" in client.texts().lower())

    # local unlock then happy path
    state.unlock()
    feed(bot, "/image", 9)
    feed(bot, PASSWORD, 10)
    check("password ok prompts totp", "TOTP" in client.texts())
    code = pyotp.TOTP(SEED).now()
    feed(bot, code, 11)
    check("photo sent", any(m == "sendPhoto" and p.get("exists") for m, p in client.calls))
    check("capture file removed", not fake_shot.with_name("shot-live.jpg").exists())
    check("session consumed", not bot.sessions)

    # replay of same code must fail
    feed(bot, "/image", 12)
    feed(bot, PASSWORD, 13)
    feed(bot, code, 14)
    check("replayed code rejected", "replay" in client.texts())

    # /lock
    feed(bot, "/lock", 15)
    check("lock command works", state.locked and "Locked" in client.texts())

    # timeout
    state.unlock()
    feed(bot, "/image", 16)
    bot.sessions[CHAT_ID].deadline = time.monotonic() - 1
    bot._expire_sessions()
    check("session expires", "expired" in client.texts().lower() and not bot.sessions)

    check("audit chain intact", audit.verify()[0])
    queue.close()
    _cleanup()
    print(f"\n{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
