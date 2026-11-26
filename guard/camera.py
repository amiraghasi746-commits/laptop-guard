"""Single-shot webcam capture with a visible local notification and secure deletion."""

from __future__ import annotations

import logging
import os
import secrets
import time
from pathlib import Path

from . import notify
from .paths import harden_file, state_dir

log = logging.getLogger(__name__)


class CameraError(RuntimeError):
    pass


def _open(index: int, timeout_ms: int):
    import cv2  # imported lazily so the bot starts fast

    backends = [cv2.CAP_DSHOW, cv2.CAP_MSMF, cv2.CAP_ANY]
    for backend in backends:
        cap = cv2.VideoCapture(index, backend)
        try:
            cap.set(cv2.CAP_PROP_OPEN_TIMEOUT_MSEC, timeout_ms)
            cap.set(cv2.CAP_PROP_READ_TIMEOUT_MSEC, timeout_ms)
            if cap.isOpened():
                return cap, cv2
        finally:
            pass
        cap.release()
    raise CameraError("camera could not be opened (in use or missing)")


def capture(index: int = 0, warmup_frames: int = 8, timeout_seconds: int = 15,
            max_width: int = 1280, notify_local: bool = True) -> Path:
    """Grab exactly one frame, shrink it, write one JPEG, return its path."""
    if notify_local:
        notify.notify("LaptopGuard", "Camera in use by an authorised Telegram request")

    started = time.monotonic()
    cap, cv2 = _open(index, timeout_seconds * 1000)
    try:
        if not cap.isOpened():
            raise CameraError("camera could not be opened")
        frame = None
        reads = max(1, warmup_frames)
        for _ in range(reads):
            if time.monotonic() - started > timeout_seconds:
                raise CameraError("camera timed out")
            ok, candidate = cap.read()
            if ok and candidate is not None:
                frame = candidate
            time.sleep(0.05)
        if frame is None:
            raise CameraError("camera returned no frame")

        height, width = frame.shape[:2]
        if width > max_width:
            scale = max_width / width
            frame = cv2.resize(frame, (max_width, int(height * scale)),
                               interpolation=cv2.INTER_AREA)

        dest = state_dir() / f"shot-{secrets.token_hex(6)}.jpg"
        if not cv2.imwrite(str(dest), frame, [cv2.IMWRITE_JPEG_QUALITY, 90]):
            raise CameraError("could not encode image")
        harden_file(dest)
        log.info("captured %dx%d -> %s", frame.shape[1], frame.shape[0], dest.name)
        return dest
    finally:
        cap.release()


def secure_delete(path: Path, passes: int = 2) -> None:
    """Overwrite the file bytes, then unlink. Best effort (SSD wear levelling wins)."""
    try:
        size = path.stat().st_size
        with path.open("r+b", buffering=0) as fh:
            for _ in range(passes):
                fh.seek(0)
                remaining = size
                block = os.urandom(65536)
                while remaining > 0:
                    fh.write(block[: min(block.__len__(), remaining)])
                    remaining -= min(len(block), remaining)
                fh.flush()
                os.fsync(fh.fileno())
    except OSError as exc:
        log.warning("overwrite failed for %s: %s", path.name, exc)
    finally:
        path.unlink(missing_ok=True)


def sweep_orphans(max_age_seconds: int = 600) -> None:
    """Delete capture files left behind by a crash."""
    cutoff = time.time() - max_age_seconds
    for item in state_dir().glob("shot-*.jpg"):
        try:
            if item.stat().st_mtime < cutoff:
                secure_delete(item, passes=1)
        except OSError:
            continue
