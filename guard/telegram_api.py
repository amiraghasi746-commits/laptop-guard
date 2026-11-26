"""Minimal Telegram Bot API client (long polling only, no inbound ports)."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

import httpx

log = logging.getLogger(__name__)

API_ROOT = "https://api.telegram.org"
MAX_MESSAGE = 3900


class TelegramError(RuntimeError):
    def __init__(self, code: int, description: str, retry_after: int = 0) -> None:
        super().__init__(f"{code}: {description}")
        self.code = code
        self.description = description
        self.retry_after = retry_after


class NetworkError(RuntimeError):
    pass


class TelegramClient:
    def __init__(self, token: str, poll_timeout: int = 25) -> None:
        self._token = token
        self.poll_timeout = poll_timeout
        self._http = httpx.Client(
            base_url=f"{API_ROOT}/bot{token}",
            timeout=httpx.Timeout(connect=10.0, read=poll_timeout + 15.0,
                                  write=30.0, pool=10.0),
            headers={"User-Agent": "laptop-guard/1.0"},
            follow_redirects=False,
            limits=httpx.Limits(max_connections=4),
        )

    def close(self) -> None:
        self._http.close()

    # -- core ---------------------------------------------------------------
    def call(self, method: str, *, attempt: int = 1, **params: Any) -> Any:
        files = params.pop("files", None)
        try:
            response = self._http.post(f"/{method}", data=params, files=files)
        except httpx.HTTPError as exc:
            if attempt < 3:
                time.sleep(1.5 * attempt)
                return self.call(method, attempt=attempt + 1, files=files, **params)
            raise NetworkError(str(exc)) from exc

        try:
            body = response.json()
        except ValueError:
            body = {"ok": False, "description": "non-json response"}

        if body.get("ok"):
            return body.get("result")

        code = int(body.get("error_code", response.status_code))
        description = str(body.get("description", "unknown error"))
        retry_after = int(body.get("parameters", {}).get("retry_after", 0) or 0)
        if code == 429 and retry_after and attempt < 3:
            log.warning("rate limited by telegram, sleeping %ss", retry_after)
            time.sleep(min(retry_after, 60))
            return self.call(method, attempt=attempt + 1, **params)
        if code >= 500 and attempt < 3:
            time.sleep(2.0 * attempt)
            return self.call(method, attempt=attempt + 1, **params)
        raise TelegramError(code, description, retry_after)

    # -- convenience --------------------------------------------------------
    def get_updates(self, offset: int) -> list[dict]:
        result = self.call(
            "getUpdates",
            timeout=self.poll_timeout,
            offset=offset,
            allowed_updates='["message"]',
        )
        return result or []

    def send_message(self, chat_id: int | str, text: str, *,
                     markup: dict | None = None, reply_to: int | None = None) -> int | None:
        if len(text) > MAX_MESSAGE:
            text = text[:MAX_MESSAGE] + "\n… truncated"
        params: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if markup:
            import json
            params["reply_markup"] = json.dumps(markup)
        if reply_to:
            params["reply_to_message_id"] = reply_to
        result = self.call("sendMessage", **params)
        return int(result["message_id"]) if result else None

    def send_photo(self, chat_id: int | str, path: Path, caption: str = "") -> None:
        with path.open("rb") as fh:
            self.call(
                "sendPhoto",
                chat_id=chat_id,
                caption=caption[:900],
                parse_mode="HTML",
                files={"photo": (path.name, fh, "image/jpeg")},
            )

    def delete_message(self, chat_id: int | str, message_id: int) -> bool:
        try:
            self.call("deleteMessage", chat_id=chat_id, message_id=message_id)
            return True
        except (TelegramError, NetworkError) as exc:
            log.info("deleteMessage failed: %s", exc)
            return False

    def get_me(self) -> dict:
        return self.call("getMe") or {}
