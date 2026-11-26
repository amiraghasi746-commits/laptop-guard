"""All secrets live in the OS keyring (Windows Credential Manager), never in code or config."""

from __future__ import annotations

import secrets as pysecrets
import sys

import keyring
from keyring.errors import KeyringError

SERVICE = "laptop-guard"
BOT_TOKEN = "telegram-bot-token"
PASSWORD_HASH = "argon2id-password-hash"
TOTP_SEED = "totp-seed"
AUDIT_KEY = "audit-chain-key"


class SecretError(RuntimeError):
    pass


def _require_secure_backend() -> None:
    backend = keyring.get_keyring()
    name = type(backend).__name__
    if sys.platform == "win32" and "WinVault" not in name:
        raise SecretError(f"unexpected keyring backend {name}; refusing to continue")
    if name in {"fail.Keyring", "null.Keyring"}:
        raise SecretError("no usable keyring backend")


def get(name: str, *, required: bool = True) -> str | None:
    _require_secure_backend()
    try:
        value = keyring.get_password(SERVICE, name)
    except KeyringError as exc:
        raise SecretError(f"keyring read failed: {exc}") from exc
    if required and not value:
        raise SecretError(f"secret {name!r} missing - run scripts/setup_secrets.py")
    return value


def set(name: str, value: str) -> None:
    _require_secure_backend()
    try:
        keyring.set_password(SERVICE, name, value)
    except KeyringError as exc:
        raise SecretError(f"keyring write failed: {exc}") from exc


def delete(name: str) -> None:
    try:
        keyring.delete_password(SERVICE, name)
    except KeyringError:
        pass


def ensure_audit_key() -> str:
    """Generate-once HMAC key for the audit hash chain."""
    existing = get(AUDIT_KEY, required=False)
    if existing:
        return existing
    key = pysecrets.token_hex(32)
    set(AUDIT_KEY, key)
    return key


def has_all() -> bool:
    return all(get(n, required=False) for n in (BOT_TOKEN, PASSWORD_HASH, TOTP_SEED))
