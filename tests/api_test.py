"""Transport-level checks against a mocked Telegram endpoint (form encoding,
429 back-off, 401 classification, photo multipart)."""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402

from guard.telegram_api import TelegramClient, TelegramError  # noqa: E402

failures: list[str] = []
seen: list[dict] = []


def check(name: str, condition: bool) -> None:
    print(("PASS " if condition else "FAIL ") + name)
    if not condition:
        failures.append(name)


def make(replies: list[httpx.Response]) -> TelegramClient:
    queue = list(replies)

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append({
            "path": request.url.path,
            "ctype": request.headers.get("content-type", ""),
            "body": request.read(),
        })
        return queue.pop(0)

    client = TelegramClient("1:tok")
    client._http = httpx.Client(base_url="https://api.telegram.org/bot1:tok",
                                transport=httpx.MockTransport(handler))
    return client


def test_ok() -> None:
    seen.clear()
    client = make([httpx.Response(200, json={"ok": True, "result": {"message_id": 5}})])
    mid = client.send_message(42, "hello", reply_to=9)
    client._http.close()
    check("message id returned", mid == 5)
    body = seen[0]["body"]
    check("form encoded", seen[0]["ctype"].startswith("application/x-www-form-urlencoded"))
    check("chat id sent", b"chat_id=42" in body)
    check("html mode forced", b"parse_mode=HTML" in body)
    check("reply target sent", b"reply_to_message_id=9" in body)


def test_getupdates() -> None:
    seen.clear()
    client = make([httpx.Response(200, json={"ok": True, "result": [
        {"update_id": 11, "message": {"message_id": 1, "text": "/status"}}]})])
    updates = client.get_updates(7)
    client._http.close()
    check("updates parsed", updates and updates[0]["update_id"] == 11)
    check("offset forwarded", b"offset=7" in seen[0]["body"])


def test_401() -> None:
    client = make([httpx.Response(401, json={"ok": False, "error_code": 401,
                                             "description": "Unauthorized"})])
    try:
        client.send_message(42, "x")
        check("401 raises", False)
    except TelegramError as exc:
        check("401 raises", exc.code == 401)
    finally:
        client._http.close()


def test_429_retry() -> None:
    client = make([
        httpx.Response(429, json={"ok": False, "error_code": 429,
                                  "description": "Too Many Requests",
                                  "parameters": {"retry_after": 1}}),
        httpx.Response(200, json={"ok": True, "result": {"message_id": 8}}),
    ])
    started = time.monotonic()
    mid = client.send_message(42, "x")
    client._http.close()
    check("retried after 429", mid == 8 and time.monotonic() - started >= 0.9)


def test_photo() -> None:
    seen.clear()
    client = make([httpx.Response(200, json={"ok": True, "result": {}})])
    path = Path(tempfile.mkdtemp()) / "shot.jpg"
    path.write_bytes(b"\xff\xd8DATA")
    client.send_photo(42, path, "cap")
    client._http.close()
    check("multipart used", seen[0]["ctype"].startswith("multipart/form-data"))
    check("file bytes in body", b"DATA" in seen[0]["body"])


def main() -> int:
    test_ok()
    test_getupdates()
    test_401()
    test_429_retry()
    test_photo()
    print(f"\n{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
