#!/usr/bin/env python3
"""Measures on this computer why two tests fail. Not for main."""

from __future__ import annotations

import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_tests import run_test  # noqa: E402

SYSTEM = os.path.join(os.environ["SystemRoot"], "System32")
POWERSHELL = os.path.join(SYSTEM, "WindowsPowerShell", "v1.0", "powershell.exe")


def say(*what) -> None:
    print(*what, flush=True)


def start(command: list[str], profile: str | None, more: dict[str, str] | None = None) -> str:
    env = dict(os.environ)
    if profile:  # like the tests, which pass on very little
        env = {name: os.environ[name] for name in ("PATH", "SystemRoot")}
        for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMPDIR", "TEMP", "TMP"):
            env[name] = profile
    env.update(more or {})
    begin = time.monotonic()
    try:
        done = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=240)
        result = f"exit code {done.returncode} {(done.stdout + done.stderr).strip()[:1500]}"
    except subprocess.TimeoutExpired:
        result = "stopped after 240 s"
    return f"{time.monotonic() - begin:.2f} s, {result}"


def powershell(script: str) -> list[str]:
    return [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script]


def shells(base: str) -> None:
    def fresh() -> str:
        return tempfile.mkdtemp(prefix="profile-", dir=base)

    folders = ("$PSVersionTable.PSVersion.ToString(); foreach ($p in $env:PSModulePath.Split(';')) { if ([IO.Directory]::Exists($p)) "
               "{ $p + ': ' + [IO.Directory]::GetDirectories($p).Length + ' modules' } else { $p + ': not there' } }")
    say("PSModulePath of this job:", os.environ.get("PSModulePath"))
    say("Windows PowerShell with an empty profile:", start(powershell(folders), fresh()))
    say("Windows PowerShell with the real profile:", start(powershell(folders), None))
    say("cmd, empty profile:", start([os.path.join(SYSTEM, "cmd.exe"), "/c", "echo x"], fresh()))
    say("no command, empty profile:", start(powershell("[Console]::Out.Write('x')"), fresh()))
    profile = fresh()
    for number in (1, 2, 3):
        file = os.path.join(profile, f"{number}.txt")
        say(f"echo, empty profile, start {number}:", start(powershell(f"echo x > '{file}'"), profile))
    for folder, _, files in os.walk(profile):
        for file in files:
            path = os.path.join(folder, file)
            say("  the profile has", os.path.relpath(path, profile), os.path.getsize(path), "bytes")
    own = {"PSModulePath": os.path.join(SYSTEM, "WindowsPowerShell", "v1.0", "Modules")}
    say("echo, empty profile, only the modules of Windows:", start(powershell("echo x"), fresh(), own))
    say("echo, real profile:", start(powershell("echo x"), None))
    pwsh = shutil.which("pwsh")
    if pwsh:
        for number in (1, 2):
            say(f"pwsh, echo, empty profile {number}:", start([pwsh, "-NoProfile", "-NonInteractive", "-Command", "echo x"], fresh()))


def repeat(program: str, base: str, name: str, times: int, jobs: int) -> None:
    begin = time.monotonic()
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        runs = [pool.submit(run_test, [os.path.abspath(program)], name, os.path.join(base, f"{name[:8]}{jobs}-{n}"), 300) for n in range(times)]
        for number, run in enumerate(runs):
            result, text = run.result()
            if result == "FAIL":
                failed += 1
                say(f"--- {name}, run {number} of {times}, {jobs} at a time")
                say(text.decode(errors="replace"))
    say(f"{name}: {failed} of {times} runs failed, {jobs} at a time, {time.monotonic() - begin:.0f} s")


def main() -> int:
    base = tempfile.mkdtemp(prefix="check-")
    say("Folder:", base, "| processors:", os.cpu_count())
    shells(base)
    for jobs in (4, 12):
        repeat(sys.argv[1], base, "the_end_of_long_work_is_announced", 80, jobs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
