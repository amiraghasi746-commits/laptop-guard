"""Local desktop notification (used when the camera fires). Best effort by design:
a failing toast must never break a capture."""

from __future__ import annotations

import base64
import logging
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

log = logging.getLogger(__name__)

APP_ID = "LaptopGuard"

_PS_TEMPLATE = r"""
$ErrorActionPreference = 'Stop'
$title = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{t}'))
$body  = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b}'))
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$nodes = $xml.GetElementsByTagName('text')
$nodes.Item(0).AppendChild($xml.CreateTextNode($title)) > $null
$nodes.Item(1).AppendChild($xml.CreateTextNode($body)) > $null
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{app}').Show($toast)
"""


def notify(title: str, body: str) -> bool:
    try:
        if sys.platform == "win32":
            return _windows_toast(title, body)
        return _linux_notify(title, body)
    except Exception as exc:  # never let a toast break the caller
        log.warning("local notification failed: %s", exc)
        return False


def _windows_toast(title: str, body: str) -> bool:
    script = _PS_TEMPLATE.format(
        t=base64.b64encode(title.encode("utf-8")).decode(),
        b=base64.b64encode(body.encode("utf-8")).decode(),
        app=APP_ID,
    )
    with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False,
                                     encoding="utf-8") as fh:
        fh.write(script)
        path = Path(fh.name)
    try:
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", str(path)],
            timeout=20, capture_output=True, check=False,
        )
        return True
    finally:
        path.unlink(missing_ok=True)


def _linux_notify(title: str, body: str) -> bool:
    if not shutil.which("notify-send"):
        return False
    subprocess.run(["notify-send", "--app-name", APP_ID, title, body],
                   timeout=10, check=False)
    return True
