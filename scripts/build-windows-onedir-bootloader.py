"""Build a windowed PyInstaller bootloader for already expanded Windows packages."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

UPSTREAM = "https://github.com/pyinstaller/pyinstaller.git"
TAG = "v6.21.0"
COMMIT = "1cda34561015a90b6e1ae31dc89703799adaf13e"
ROOT = Path(__file__).resolve().parents[1]
PATCH = Path(__file__).with_name("windows-pyinstaller-onedir.patch")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="Fresh directory under this checkout's dist.")
    args = parser.parse_args()
    if sys.platform != "win32" or sys.maxsize <= 2**32:
        parser.error("The bootloader build requires 64-bit Windows Python.")
    dist = ROOT / "dist"
    work = args.work.resolve()
    if dist.is_symlink() or work == dist or not work.is_relative_to(dist):
        parser.error("The build directory must be inside the checkout's dist.")
    work.mkdir(parents=True)
    temporary = work / "temp"
    temporary.mkdir()
    source = work / "source"
    system = Path(os.environ["SystemRoot"])
    git = [
        "git", "-c", "credential.interactive=never", "-c", "core.autocrlf=false",
    ]
    env = os.environ.copy()
    env.update(TMP=str(temporary), TEMP=str(temporary), GIT_TERMINAL_PROMPT="0")
    subprocess.run([*git, "clone", "--depth", "1", "--branch", TAG, UPSTREAM, str(source)],
                   env=env, check=True)
    actual = subprocess.check_output([*git, "-C", str(source), "rev-parse", "HEAD"],
                                     env=env, text=True).strip()
    if actual != COMMIT:
        raise SystemExit("The PyInstaller tag does not resolve to the pinned commit.")
    subprocess.run([*git, "-C", str(source), "apply", "--check", str(PATCH)],
                   env=env, check=True)
    subprocess.run([*git, "-C", str(source), "apply", str(PATCH)], env=env, check=True)
    # Waf finds MSVC via Visual Studio Installer. Keep unrelated host command
    # paths and compiler overrides out of its cmd.exe environment.
    env["PATH"] = os.pathsep.join(str(x) for x in (system / "System32", system, system / "System32/Wbem"))
    for setting in ("CC", "CFLAGS", "CL", "LDFLAGS", "LINK", "_LINK_"):
        env.pop(setting, None)
    env["_CL_"] = "/DFAMILY_LAW_ONEDIR_ONLY"
    subprocess.run([sys.executable, "waf", "all", "--target-arch=64bit"],
                   cwd=source / "bootloader", env=env, check=True)
    executable = source / "PyInstaller/bootloader/Windows-64bit-intel/runw.exe"
    receipt = {
        "source_commit": actual,
        "patch_sha256": hashlib.sha256(PATCH.read_bytes()).hexdigest(),
        "bootloader": executable.relative_to(work).as_posix(),
        "bootloader_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
    }
    (work / "build-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(executable)


if __name__ == "__main__":
    main()
