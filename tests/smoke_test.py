"""Smoke checks that need no Telegram token: masking, audit chain, TOTP replay,
rate limits, config validation, queue durability."""

from __future__ import annotations

import os
import sys
import tempfile
import time
import getpass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

_scratch = tempfile.mkdtemp(prefix="guard-test-")
os.environ["LOCALAPPDATA"] = _scratch
os.environ["XDG_STATE_HOME"] = _scratch

from guard import masking, secretstore  # noqa: E402

secretstore.SERVICE = "laptop-guard-test"  # keep production secrets untouched

from guard.audit import AuditLog  # noqa: E402
from guard.ratelimit import RateLimiter  # noqa: E402
from guard.queue_store import EventQueue  # noqa: E402
from guard.statestore import StateStore  # noqa: E402

failures: list[str] = []


def check(name: str, condition: bool) -> None:
    print(("PASS " if condition else "FAIL ") + name)
    if not condition:
        failures.append(name)


def test_masking() -> None:
    home = str(Path.home())
    out = masking.mask_path(home + r"\Projects\deep\report.docx")
    check("mask_path hides home", out.startswith("~"))
    check("mask_path keeps name", out.endswith("report.docx"))
    check("mask_path keeps two parts max", out.count(os.sep) <= 3)
    check("mask_user masks account",
          "***" in masking.mask_user(f"C:/Users/{getpass.getuser()}/notes.txt"))


def test_audit_chain() -> None:
    secretstore.set(secretstore.AUDIT_KEY, "ab" * 32)
    log = AuditLog("audit.test.jsonl")
    for i in range(5):
        log.append("test", n=i)
    ok, bad, detail = log.verify()
    check("audit chain verifies", ok and bad is None)
    lines = log.path.read_text(encoding="utf-8").splitlines()
    lines[2] = lines[2].replace('"n": 2', '"n": 99')
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, bad, _ = AuditLog("audit.test.jsonl").verify()
    check("audit detects edit", not ok and bad == 3)


def test_state_policy() -> None:
    state = StateStore("state.test.json")
    streak, wait = state.register_failure()
    check("first failure no lockout", streak == 1 and wait == 0)
    state.register_failure()
    streak, wait = state.register_failure()
    check("third failure locks", streak == 3 and wait >= 60)
    check("locked flag set", state.locked)
    state.unlock()
    check("unlock clears", not state.locked and state.get("fail_streak") == 0)


def test_queue() -> None:
    queue = EventQueue("queue.test.sqlite3")
    queue.push("event-a")
    queue.push("event-b")
    rows = queue.fetch(5)
    check("queue stores events", [r.text for r in rows] == ["event-a", "event-b"])
    queue.delete([rows[0].rowid])
    check("queue delete works", [r.text for r in queue.fetch(5)] == ["event-b"])
    queue.prune(1, 72)
    check("queue prune keeps rows", queue.count() == 1)
    queue.close()


def test_ratelimit() -> None:
    limiter = RateLimiter(3, 2, 60)
    check("general allows 3", all(limiter.check_general()[0] for _ in range(3)))
    allowed, retry = limiter.check_general()
    check("general blocks 4th", not allowed and retry >= 1)
    check("sensitive independent", limiter.check_sensitive()[0])


def test_totp_replay() -> None:
    import pyotp
    from guard.auth import Auth

    secretstore.set(secretstore.PASSWORD_HASH, "x")
    secretstore.set(secretstore.TOTP_SEED, pyotp.random_base32())
    from argon2 import PasswordHasher
    secretstore.set(secretstore.PASSWORD_HASH, PasswordHasher().hash("pw-123456789"))

    state = StateStore("state.totp.json")
    audit = AuditLog("audit.totp.jsonl")
    auth = Auth(state, audit)
    code = auth._totp.now()
    ok, reason = auth.verify_totp(code)
    check("totp accepts current", ok and reason == "ok")
    ok, reason = auth.verify_totp(code)
    check("totp rejects replay", not ok and reason == "replay")
    check("password verifies", auth.verify_password("pw-123456789"))
    check("password rejects", not auth.verify_password("nope"))


def test_config() -> None:
    from guard.config import ConfigError, load_config

    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "c.toml"
        folder = Path(tmp).as_posix()
        cfg.write_text(
            "[telegram]\nallowed_user_id = 1\nallowed_chat_id = 1\n"
            f'[[folders]]\npath = "{folder}"\n', encoding="utf-8",
        )
        parsed = load_config(cfg)
        check("config loads", parsed.allowed_user_id == 1 and parsed.watch_folders)
        cfg.write_text("[telegram]\nallowed_user_id = 0\nallowed_chat_id = 1\n"
                       f'[[folders]]\npath = "{folder}"\n', encoding="utf-8")
        try:
            load_config(cfg)
            check("config rejects zero id", False)
        except ConfigError:
            check("config rejects zero id", True)


def _cleanup() -> None:
    for key in (secretstore.BOT_TOKEN, secretstore.PASSWORD_HASH,
                secretstore.TOTP_SEED, secretstore.AUDIT_KEY):
        secretstore.delete(key)


def main() -> int:
    started = time.time()
    test_masking()
    test_audit_chain()
    test_state_policy()
    test_queue()
    test_ratelimit()
    test_totp_replay()
    test_config()
    _cleanup()
    print(f"\n{len(failures)} failure(s) in {time.time() - started:.2f}s")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
