"""One-time secret provisioning: bot token, argon2id password hash, TOTP seed.

Nothing is written to disk; everything goes to the OS keyring. Re-running rotates
all secrets. Run it in your own interactive terminal, never over a remote session.
"""

from __future__ import annotations

import getpass
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pyotp  # noqa: E402
import qrcode  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402

from guard import secretstore  # noqa: E402

MIN_PASSWORD = 12


def _fail(message: str) -> int:
    print(f"error: {message}")
    return 1


def _prompt_token() -> str:
    token = getpass.getpass("Bot token (hidden input): ").strip()
    if not token or ":" not in token:
        raise ValueError("token looks wrong (expected 123456:AA...)")
    return token


def _validate_token(token: str) -> dict:
    from guard.telegram_api import TelegramClient

    client = TelegramClient(token)
    try:
        me = client.get_me()
    finally:
        client.close()
    if not me.get("is_bot"):
        raise ValueError("this token does not belong to a bot")
    return me


def _prompt_password() -> str:
    first = getpass.getpass(f"New bot password (min {MIN_PASSWORD} chars, hidden): ")
    if len(first) < MIN_PASSWORD:
        raise ValueError(f"password shorter than {MIN_PASSWORD} characters")
    if first != getpass.getpass("Repeat password: "):
        raise ValueError("passwords do not match")
    return first


def _prompt_ids() -> tuple[int, int]:
    raw_user = input("Your numeric Telegram user_id: ").strip()
    raw_chat = input("Your chat_id (send /start to @userinfobot, or same as user_id): ").strip()
    user_id, chat_id = int(raw_user), int(raw_chat or raw_user)
    if user_id <= 0:
        raise ValueError("user_id must be positive")
    return user_id, chat_id


def _enrol_totp(label: str) -> str:
    seed = pyotp.random_base32()
    uri = pyotp.TOTP(seed).provisioning_uri(name=label, issuer_name="LaptopGuard")
    qr = qrcode.QRCode(border=2)
    qr.add_data(uri)
    qr.make(fit=True)
    print("\nScan this QR with your authenticator app:\n")
    qr.print_ascii(invert=True)
    print(f"\nManual secret: {seed}\n")
    for _ in range(3):
        code = input("Enter the current 6-digit code to confirm: ").strip()
        if pyotp.TOTP(seed).verify(code, valid_window=1):
            return seed
        print("  not valid, try the next code")
    raise ValueError("TOTP confirmation failed")


def main() -> int:
    if not secretstore.has_all():
        print("Fresh setup: the three secrets will be created now.\n")
    try:
        token = _prompt_token()
        me = _validate_token(token)
        password = _prompt_password()
        user_id, chat_id = _prompt_ids()
        seed = _enrol_totp(f"laptop-guard:{user_id}")
    except (ValueError, secretstore.SecretError) as exc:
        return _fail(str(exc))
    except Exception as exc:  # network, keyring
        return _fail(f"{type(exc).__name__}: {exc}")

    hasher = PasswordHasher()
    secretstore.set(secretstore.BOT_TOKEN, token)
    secretstore.set(secretstore.PASSWORD_HASH, hasher.hash(password))
    secretstore.set(secretstore.TOTP_SEED, seed)
    secretstore.ensure_audit_key()

    print("\nstored in the OS keyring:")
    print(f"  service={secretstore.SERVICE} keys=bot-token, password-hash, totp-seed, audit-key")
    print(f"  bot=@{me.get('username')} whitelist={user_id}/{chat_id}")
    print(json.dumps({"next": "edit config/config.toml, then run scripts/install_service.py"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
