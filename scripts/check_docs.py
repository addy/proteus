#!/usr/bin/env python3
"""Compares the number of tests and the size of proteus.com in the docs with the real ones.

    make test release && python3 scripts/check_docs.py

The release workflow runs this before it publishes. Pull requests don't: these numbers are updated
when a branch is merged, so there it would fail every time.
"""

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Every place that states one of the two numbers. Each group of a pattern is one statement.
TEST_COUNT = (
    ("README.md", r"\((\d+) tests\)"),
    ("CONTRIBUTING.md", r"\((\d+) tests\)"),
    ("docs/BUILDING.md", r"\*\*(\d+) tests\*\*"),
    ("docs/BUILDING.md", r"The (\d+)-test suite"),
)
PROGRAM_SIZE = (
    ("README.md", r"Single ~([\d.]+ MiB)"),
    ("README.md", r"\(fat, .*?\)\* \| \*\*([\d.]+ MB)\*\*"),
    ("docs/BUILDING.md", r"universal APE \(~([\d.]+ MiB) / ([\d.]+ MB)\)"),
    ("docs/ARCHITECTURE.md", r"\*\*([\d.]+ MiB) / ([\d.]+ MB)\*\*"),
)
UNITS = {"MB": 1000 ** 2, "MiB": 1024 ** 2}


def size_like(stated: str, size: int) -> str:
    """The size, in the unit and as precise as the stated one, for example "5.29 MiB"."""
    number, unit = stated.split()
    decimals = len(number.partition(".")[2])
    return f"{size / UNITS[unit]:.{decimals}f} {unit}"


def problems(root: str, tests: int, size: int) -> list:
    """Returns a line for every number that is wrong or can't be found."""
    places = [(name, pattern, lambda stated: str(tests)) for name, pattern in TEST_COUNT]
    places += [(name, pattern, lambda stated: size_like(stated, size)) for name, pattern in PROGRAM_SIZE]
    found = []
    for name, pattern, real in places:
        with open(os.path.join(root, name), encoding="utf-8") as f:
            text = f.read()
        matches = list(re.finditer(pattern, text))
        if not matches:
            found.append(f"{name}: nothing matches {pattern!r}. If its text has changed, change scripts/check_docs.py.")
        for match in matches:
            line = text.count("\n", 0, match.start()) + 1
            found += [f"{name}:{line}: {stated} should be {real(stated)} (in {match[0]!r})"
                      for stated in match.groups() if stated != real(stated)]
    return found


def main() -> int:
    program, test_program = (os.path.join(ROOT, "build", name) for name in ("proteus.com", "proteus-tests.com"))
    shell = [] if os.name == "nt" else ["sh"]  # these files are also shell scripts
    names = subprocess.run([*shell, test_program, "--list"], stdout=subprocess.PIPE, check=True).stdout.split()
    size = os.path.getsize(program)
    print(f"{len(names)} tests, proteus.com has {size:,} bytes")
    found = problems(ROOT, len(names), size)
    for line in found:
        print(line, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
