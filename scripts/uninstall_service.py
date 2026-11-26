"""Remove the scheduled tasks and the toast AppUserModelId. State and keyring stay."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

TASKS = ("LaptopGuard", "LaptopGuardWatchdog")

SCRIPT = """
$ErrorActionPreference = 'Continue'
foreach ($t in @('LaptopGuard', 'LaptopGuardWatchdog')) {
    Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
}
Remove-Item -Path 'HKCU:\\Software\\Classes\\AppUserModelId\\LaptopGuard' -Force -ErrorAction SilentlyContinue
Write-Output 'uninstalled'
"""


def main() -> int:
    if sys.platform != "win32":
        print("Windows only")
        return 1
    with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False,
                                     encoding="utf-8") as fh:
        fh.write(SCRIPT)
        path = fh.name
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path],
        capture_output=True, text=True,
    )
    Path(path).unlink(missing_ok=True)
    print(result.stdout.strip() or result.stderr.strip())
    print("keyring secrets and local state were kept")
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
