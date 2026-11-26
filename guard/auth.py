"""Two-factor gate for sensitive commands: argon2id password + one-shot TOTP.

All comparisons are constant time. Failures feed an exponential-backoff lockout
that keeps sensitive commands closed until a local unlock.
"""

from __future__ import annotations

import hmac
import time
from typing import Callable

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import secretstore
from .audit import AuditLog
from .statestore import StateStore

TOTP_INTERVAL = 30
TOTP_DIGITS = 6
MAX_FAILURES = 3
BASE_BACKOFF = 60
MAX_BACKOFF = 3600


class Auth:
    def __init__(self, state: StateStore, audit: AuditLog,
                 alert: Callable[[str], None] | None = None) -> None:
        self.state = state
        self.audit = audit
        self.alert = alert or (lambda _msg: None)
        self._hasher = PasswordHasher()
        self._password_hash = secretstore.get(secretstore.PASSWORD_HASH) or ""
        self._totp = pyotp.TOTP(secretstore.get(secretstore.TOTP_SEED) or "",
                                digits=TOTP_DIGITS, interval=TOTP_INTERVAL)

    # -- gate ---------------------------------------------------------------
    def blocked_reason(self) -> str | None:
        if self.state.locked:
            remaining = self.state.lockout_remaining()
            return f"locked (unlock locally, {remaining}s backoff left)" if remaining else "locked"
        remaining = self.state.lockout_remaining()
        if remaining:
            return f"backoff, retry in {remaining}s"
        return None

    # -- credentials --------------------------------------------------------
    def verify_password(self, candidate: str) -> bool:
        try:
            return bool(self._hasher.verify(self._password_hash, candidate))
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def verify_totp(self, candidate: str) -> tuple[bool, str]:
        code = candidate.strip().replace(" ", "")
        if not code.isdigit() or len(code) != TOTP_DIGITS:
            return False, "format"
        now = int(time.time() // TOTP_INTERVAL)
        last = self.state.totp_step()
        matched = 0
        for step in (now + 1, now, now - 1):
            if step <= last:
                continue
            expected = self._totp.at(step * TOTP_INTERVAL)
            if hmac.compare_digest(expected, code):
                matched = max(matched, step)
        if not matched:
            return False, "replay" if self._within_replay_window(now) else "mismatch"
        self.state.advance_totp_step(matched)
        return True, "ok"

    def _within_replay_window(self, now: int) -> bool:
        last = self.state.totp_step()
        return last >= now - 1

    # -- failure policy -----------------------------------------------------
    def fail(self, reason: str, notify_alert: bool = True) -> tuple[int, int]:
        streak, wait = self.state.register_failure(MAX_FAILURES, BASE_BACKOFF, MAX_BACKOFF)
        locked_now = streak >= MAX_FAILURES
        if locked_now:
            self.state.lock()
        self.audit.append("auth_fail", reason=reason, streak=streak, locked=locked_now,
                          backoff_s=wait)
        if locked_now and notify_alert:
            self.alert(
                "🚨 <b>Sensitive commands locked</b>\n"
                f"Reason: {reason}\n"
                f"Failures: {streak}\n"
                f"Backoff: {wait}s\n"
                "Sensitive commands stay closed until you unlock on the laptop."
            )
        return streak, wait

    def succeed(self) -> None:
        self.state.register_success()
        self.audit.append("auth_ok")
