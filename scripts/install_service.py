"""Register the guard (and its external watchdog) with Task Scheduler.

Elevated shell -> start-at-boot task running as you via S4U (no login needed).
Normal shell  -> start-at-logon task (still automatic, needs a logged-in session,
which also makes webcam capture and toasts reliable).

Least privilege: tasks run Limited (never elevated), in your own user context.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
TASK_GUARD = "LaptopGuard"
TASK_WATCHDOG = "LaptopGuardWatchdog"


def is_elevated() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except AttributeError:
        return False


def pythonw() -> Path:
    candidate = Path(sys.executable).with_name("pythonw.exe")
    return candidate if candidate.exists() else Path(sys.executable)


def ps_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def build_script(mode: str) -> str:
    user = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}"
    py = str(pythonw())
    workdir = str(PROJECT)
    boot = mode == "boot"

    guard_action = (f"New-ScheduledTaskAction -Execute {ps_literal(py)} "
                    f"-Argument '-m guard.cli run' -WorkingDirectory {ps_literal(workdir)}")
    watch_action = (f"New-ScheduledTaskAction -Execute {ps_literal(py)} "
                    f"-Argument '-m guard.cli watchdog' -WorkingDirectory {ps_literal(workdir)}")

    repeated = ("New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) "
                "-RepetitionInterval (New-TimeSpan -Minutes 5) "
                "-RepetitionDuration (New-TimeSpan -Days 3650)")

    if boot:
        guard_triggers = "@((New-ScheduledTaskTrigger -AtStartup))"
        watch_triggers = f"@((New-ScheduledTaskTrigger -AtStartup), ({repeated}))"
        principal = (f"New-ScheduledTaskPrincipal -UserId {ps_literal(user)} "
                     f"-LogonType S4U -RunLevel Limited")
    else:
        at_logon = f"New-ScheduledTaskTrigger -AtLogOn -User {ps_literal(user)}"
        guard_triggers = f"@(({at_logon}))"
        watch_triggers = f"@(({at_logon}), ({repeated}))"
        principal = f"New-ScheduledTaskPrincipal -UserId {ps_literal(user)} -LogonType Interactive"

    settings = (
        "New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
        "-StartWhenAvailable -MultipleInstances IgnoreNew "
        "-ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 "
        "-RestartInterval (New-TimeSpan -Minutes 1) -DisallowHardTerminate:$false"
    )

    return f"""
$ErrorActionPreference = 'Stop'
$settings = {settings}

$guardTriggers = {guard_triggers}
$guard = New-ScheduledTask -Action ({guard_action}) -Trigger $guardTriggers `
    -Principal ({principal}) -Settings $settings -Description 'LaptopGuard monitor'
Register-ScheduledTask -TaskName {ps_literal(TASK_GUARD)} -InputObject $guard -Force | Out-Null

$watchTriggers = {watch_triggers}
$watch = New-ScheduledTask -Action ({watch_action}) -Trigger $watchTriggers `
    -Principal ({principal}) -Settings $settings -Description 'LaptopGuard heartbeat watchdog'
Register-ScheduledTask -TaskName {ps_literal(TASK_WATCHDOG)} -InputObject $watch -Force | Out-Null

$appId = 'HKCU:\\Software\\Classes\\AppUserModelId\\LaptopGuard'
New-Item -Path $appId -Force | Out-Null
Set-ItemProperty -Path $appId -Name DisplayName -Value 'LaptopGuard'
Set-ItemProperty -Path $appId -Name IconUri -Value {ps_literal(str(PROJECT / 'assets' / 'guard.ico'))}

Write-Output 'registered'
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["auto", "boot", "logon"], default="auto")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if sys.platform != "win32":
        print("Windows only; on Linux use the provided systemd unit instead.")
        return 1

    elevated = is_elevated()
    mode = args.mode
    if mode == "auto":
        mode = "boot" if elevated else "logon"
    if args.mode == "boot" and not elevated:
        print("note: a boot task registered from a normal shell may need elevation")

    script = build_script(mode)
    if args.dry_run:
        print(script)
        return 0

    with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False,
                                     encoding="utf-8") as fh:
        fh.write(script)
        path = fh.name
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path],
        capture_output=True, text=True,
    )
    Path(path).unlink(missing_ok=True)
    print(result.stdout.strip())
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        return result.returncode
    print(f"mode={mode} tasks={TASK_GUARD},{TASK_WATCHDOG} run-level=Limited")
    if mode == "logon":
        print("hint: for boot-time start without login, re-run this from an elevated shell with --mode boot")
    return 0


if __name__ == "__main__":
    sys.exit(main())
