#!/usr/bin/env python3
"""Runs the C++ tests side by side: one process per test, each with a temporary folder of its own.

    python3 tests/run_tests.py build/proteus-tests.com                 # all tests
    python3 tests/run_tests.py build/proteus-tests.com sqlite_store    # only this one

Most tests spend their time waiting for a timer, a mock server or a child process, so this takes a
fraction of the time that the test program needs to run them one after the other. The results and the exit
code mean the same as those of the test program. It needs only Python's standard library.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

WINDOWS = os.name == "nt"

# What the test program prints around the result of its one test.
FRAME = re.compile(rb"^Running 1 of \d+ tests on .*\n|\n?^Summary: \d+ passed, \d+ failed, \d+ skipped\n", re.M)

running_programs = set()


def say(text: bytes) -> None:
    sys.stdout.buffer.write(text)
    sys.stdout.buffer.flush()


def run_test(command: list[str], name: str, folder: str, timeout: float) -> tuple[str, bytes]:
    """Runs one test. Returns PASS, SKIP or FAIL, and what it printed."""
    os.mkdir(folder)
    env = {**os.environ, "TMPDIR": folder, "TEMP": folder, "TMP": folder}
    problem = ""
    # A file and not a pipe: a program that the test leaves behind would keep a pipe open.
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen([*command, name], env=env, stdin=subprocess.DEVNULL, stdout=output,
                                   stderr=subprocess.STDOUT)
        running_programs.add(process)
        try:
            code = process.wait(timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            code = process.wait()
            problem = f"stopped, because it wasn't done after {timeout:g} seconds"
        running_programs.discard(process)
        output.seek(0)
        text = FRAME.sub(b"", output.read().replace(b"\r\n", b"\n"))

    results = re.findall(rb"^  (PASS|SKIP|FAIL) " + name.encode() + rb"\b", text, re.M)
    result = results[-1].decode() if results else ""
    if code == 0 and not problem and result in ("PASS", "SKIP"):
        shutil.rmtree(folder, ignore_errors=True)  # on Windows, a file that is still open stays
        return result, text
    if result != "FAIL":  # it crashed or hung, so it couldn't say so itself
        text += f"  FAIL {name} ({problem or f'ended with exit code {code}'})\n".encode()
    return "FAIL", text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("program", help="build/proteus-tests.com")
    parser.add_argument("tests", nargs="*", metavar="test", help="without a name, all tests run")
    parser.add_argument("-j", "--jobs", type=int, default=min(16, max(2, os.cpu_count() or 2)),
                        help="tests at the same time (default here: %(default)s)")
    parser.add_argument("--loader", help="a program that starts the test program")
    parser.add_argument("--timeout", type=float, default=300, help="seconds for each test (default: %(default)s)")
    args = parser.parse_args()

    # The program file is also a shell script. Linux and macOS may not be able to start it directly.
    loader = [args.loader] if args.loader else [] if WINDOWS else ["/bin/sh"]
    command = [*loader, os.path.abspath(args.program)]
    listing = subprocess.run([*command, "--list"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    if listing.returncode != 0:
        return listing.returncode
    all_tests = listing.stdout.decode().split()
    for name in args.tests:
        if name not in all_tests:
            print(f"No test is named {name}.", file=sys.stderr)
            return 2
    tests = list(dict.fromkeys(args.tests or all_tests))

    say(f"Running {len(tests)} of {len(all_tests)} tests, {args.jobs} at a time...\n".encode())
    start = time.monotonic()
    base = tempfile.mkdtemp(prefix="proteus-")
    count = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    failed = []
    with concurrent.futures.ThreadPoolExecutor(max(1, args.jobs)) as pool:
        # Short names, because Windows limits the length of a path, and the terminal cuts off long ones.
        folders = {name: os.path.join(base, str(number)) for number, name in enumerate(tests)}
        running = {pool.submit(run_test, command, name, folders[name], args.timeout): name for name in tests}
        try:
            for future in concurrent.futures.as_completed(running):
                result, text = future.result()
                count[result] += 1
                if result == "FAIL":
                    failed.append(running[future])
                say(text)
        except BaseException:
            # For example Ctrl+C. Python ends only once the running tests have ended, so stop them.
            pool.shutdown(wait=False, cancel_futures=True)
            for process in list(running_programs):
                process.kill()
            raise

    seconds = time.monotonic() - start
    if failed:
        print("\nFailed (with the folder that the test has left):")
        for name in failed:
            print(f"  {name}  {folders[name]}")
    else:
        shutil.rmtree(base, ignore_errors=True)
    print(f"\nSummary: {count['PASS']} passed, {count['FAIL']} failed, {count['SKIP']} skipped "
          f"in {seconds:.1f} seconds", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
