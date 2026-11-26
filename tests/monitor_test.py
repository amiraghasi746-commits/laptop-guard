"""Monitor-level checks: file events, app open/close, boot announcement."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

_scratch = tempfile.mkdtemp(prefix="guard-mon-")
os.environ["LOCALAPPDATA"] = _scratch
os.environ["XDG_STATE_HOME"] = _scratch

from guard.monitor.apps import AppMonitor  # noqa: E402
from guard.monitor.files import FileMonitor  # noqa: E402
from guard.monitor.system import SystemMonitor  # noqa: E402
from guard.statestore import StateStore  # noqa: E402

failures: list[str] = []
events: list[tuple[str, str]] = []


def emit(kind: str, text: str) -> None:
    events.append((kind, text))


def check(name: str, condition: bool) -> None:
    print(("PASS " if condition else "FAIL ") + name)
    if not condition:
        failures.append(name)


def wait_for(predicate, seconds: float = 8.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.2)
    return False


def test_files() -> None:
    folder = Path(_scratch) / "watched"
    folder.mkdir()
    monitor = FileMonitor(emit, ("*.tmp",))
    check("watcher scheduled", monitor.start(((str(folder), True),)) == 1)
    target = folder / "report.docx"
    target.write_text("x", encoding="utf-8")
    check("open event seen", wait_for(lambda: any(k == "opened" for k, _ in events)))
    events.clear()
    time.sleep(2.3)  # outside the create-burst debounce window
    target.write_text("y" * 200, encoding="utf-8")
    check("modify event seen", wait_for(lambda: any(k == "modified" for k, _ in events)))
    events.clear()
    junk = folder / "scratch.tmp"
    junk.write_text("z", encoding="utf-8")
    check("ignored glob silent", not any("scratch.tmp" in t for _, t in events))
    target.unlink()
    check("delete event seen", wait_for(lambda: any(k == "deleted" for k, _ in events)))
    masked = next(t for k, t in events if k == "deleted")
    check("path masked", "..." in masked and "report.docx" in masked)
    monitor.stop()


def test_apps() -> None:
    events.clear()
    monitor = AppMonitor(emit, (), 0.5, 0.0, os.getpid())
    monitor.start()
    time.sleep(1.0)
    proc = subprocess.Popen(["notepad.exe"])
    try:
        ok = wait_for(lambda: any(k == "app_open" and "notepad" in t.lower() for k, t in events), 12)
        check("app open seen", ok)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    check("app close seen",
          wait_for(lambda: any(k == "app_close" and "notepad" in t.lower() for k, t in events), 12))
    monitor.stop()


def test_system() -> None:
    events.clear()
    monitor = SystemMonitor(emit, StateStore("mon-state.json"))
    monitor.start()
    check("boot announced", wait_for(lambda: any(k == "boot" for k, _ in events), 5))
    monitor.announce_exit()
    check("shutdown announced", any(k == "shutdown" for k, _ in events))
    monitor.stop()


def main() -> int:
    test_files()
    test_apps()
    test_system()
    print(f"\n{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
