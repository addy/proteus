#!/usr/bin/env python3
"""Tests of the scripts that build and check Proteus. `make test` runs them next to the C++ tests."""

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))

import smoke  # noqa: E402
from terminal import Screen, Terminal  # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "scripts"))
import check_docs  # noqa: E402

WINDOWS = os.name == "nt"


def write(path: str, content: str, executable: bool = False) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    if executable:
        os.chmod(path, 0o755)


def read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def change_one_byte(path: str) -> None:
    with open(path, "r+b") as f:
        middle = os.path.getsize(path) // 2
        f.seek(middle)
        byte = f.read(1)[0]
        f.seek(middle)
        f.write(bytes([byte ^ 1]))


class ScratchTest(unittest.TestCase):
    """A test with a folder of its own, self.dir."""

    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="proteus-tooling-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def path(self, *parts: str) -> str:
        return os.path.join(self.dir, *parts)

    def run_script(self, command: list, env: dict) -> tuple:
        result = subprocess.run(command, env={**os.environ, **env}, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        return result.returncode, result.stdout.decode("utf-8", "replace")


class SmokeResults(unittest.TestCase):
    """What tests/smoke.py makes of a check that passes or fails."""

    def run_one(self, passes: bool, expected_on: tuple = ()) -> tuple:
        def example(_box):
            """An example."""
            assert passes, "it is broken"

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = smoke.run_checks([example], lambda name: None, {"example": (expected_on, "some-branch")}, "linux")
        return code, output.getvalue()

    def test_pass(self):
        code, output = self.run_one(passes=True)
        self.assertEqual(code, 0)
        self.assertIn("PASS example", output)

    def test_failure(self):
        code, output = self.run_one(passes=False)
        self.assertEqual(code, 1)
        self.assertIn("FAIL example", output)
        self.assertIn("it is broken", output)

    def test_expected_failure(self):
        code, output = self.run_one(passes=False, expected_on=("linux",))
        self.assertEqual(code, 0)
        self.assertIn("KNOWN example", output)
        self.assertIn("some-branch", output)

    def test_failure_that_is_expected_on_another_system(self):
        self.assertEqual(self.run_one(passes=False, expected_on=("windows",))[0], 1)

    def test_expected_failure_that_passes(self):
        code, output = self.run_one(passes=True, expected_on=("linux",))
        self.assertEqual(code, 1)
        self.assertIn("FIXED example", output)
        self.assertIn("EXPECTED_FAILURES", output)

    def test_list_names_existing_checks(self):
        names = {function.__name__ for function in smoke.CHECKS}
        self.assertLessEqual(set(smoke.EXPECTED_FAILURES), names)


class ScreenOfATerminal(unittest.TestCase):
    """What tests/terminal.py makes of the output of a program."""

    def show(self, *parts: str, columns: int = 10, rows: int = 4) -> list:
        screen = Screen(columns, rows)
        for part in parts:
            screen.write(part)
        self.assertEqual(screen.unknown, set())
        return screen.text().split("\n")

    def test_text_and_colors(self):
        self.assertEqual(self.show("one\r\n\x1b[1;38;2;9;9;9mtwo\x1b[0m!"), ["one", "two!", "", ""])

    def test_long_lines_wrap(self):
        self.assertEqual(self.show("0123456789ab"), ["0123456789", "ab", "", ""])
        self.assertEqual(self.show("0123456789\r\nab"), ["0123456789", "ab", "", ""])

    def test_wide_and_combined_characters(self):
        self.assertEqual(self.show("🍒\x1b[3Gx, e\u0301\x1b[7G!"), ["🍒x, e\u0301!", "", "", ""])
        # Changing one half of a wide character removes the other half, too.
        self.assertEqual(self.show("-🍒-\x1b[2Ga", "\r\n-🍒-\x1b[3Ga", "\r\n-🍒-\x1b[3G\x1b[X"), ["-a -", "- a-", "-  -", ""])
        self.assertEqual(self.show("-🍒-\x1b[3G\x1b[P", "\r\n-🍒-\x1b[3G\x1b[@", "\r\n-🍒-\x1b[3G\x1b[K"), ["- -", "-   -", "-", ""])

    def test_moves_and_erasing(self):
        self.assertEqual(self.show("abcdef\x1b[3G\x1b[K\x1b[3;2Hx\x1b[Ay\x1b[2Dz\x1b[1;1H\x1b[X"), [" b", " zy", " x", ""])
        self.assertEqual(self.show("abcdef\x1b[2G\x1b[2P\x1b[@"), ["a def", "", "", ""])
        self.assertEqual(self.show("a\r\nb\r\nc\x1b[2;1H\x1b[J"), ["a", "", "", ""])

    def test_scrolling(self):
        self.assertEqual(self.show("a\r\nb\r\nc\r\nd\r\ne"), ["b", "c", "d", "e"])
        lines = "a\r\nb\r\nc\r\nd\x1b[2;3r"  # only the second and the third line scroll
        self.assertEqual(self.show(lines, "\x1b[3;1H\nx"), ["a", "c", "x", "d"])
        self.assertEqual(self.show(lines, "\x1b[2;1H\x1bMx"), ["a", "x", "b", "d"])
        self.assertEqual(self.show(lines, "\x1b[2;1H\x1b[M"), ["a", "c", "", "d"])

    def test_alternate_screen(self):
        self.assertEqual(self.show("shell\x1b[?1049h\x1b[Hprogram"), ["program", "", "", ""])
        self.assertEqual(self.show("shell\x1b[?1049h\x1b[Hprogram\r\n\x1b[?1049l>"), ["shell>", "", "", ""])

    def test_changed_modes(self):
        screen = Screen(10, 2)
        screen.write("\x1b[?25l\x1b[?1000;1006h\x1b[?7h\x1b[>1u")
        self.assertEqual(screen.changed, {"25", "1000", "1006", "keyboard"})
        screen.write("\x1b[<u\x1b[?1000l\x1b[?25h")
        self.assertEqual(screen.changed, {"1006"})

    def test_another_size(self):
        screen = Screen(10, 3)
        screen.write("shell\r\n$ \x1b[?1049h\x1b[Habcdef\r\nx\r\ny")
        screen.resize(4, 2)
        self.assertEqual(screen.text(), "abcd\nx")
        screen.resize(6, 3)
        screen.write("\x1b[3;1Hz")
        self.assertEqual(screen.text(), "abcd\nx\nz")
        screen.write("\x1b[?1049l>")
        self.assertEqual(screen.text(), "shel\n$ >\n")

    def test_messages_and_questions_show_nothing(self):
        self.assertEqual(self.show("a\x1b]0;title\x07b\x1b_Gi=31;AAAA\x1b\\c\x1b[c\x1b[?25ld\x1b(Be"), ["abcde", "", "", ""])

    def test_sequences_that_arrive_in_pieces(self):
        self.assertEqual(self.show("ab\x1b", "[", "1;", "1Hc\x1b]0;ti", "tle\x1b", "\\d"), ["cd", "", "", ""])

    def test_what_no_terminal_knows_is_left_out(self):
        screen = Screen(10, 2)
        for part in ("a\x1b", "\x1b[1mb", "\x1b\r\nc"):
            screen.write(part)
        self.assertEqual(screen.text(), "ab\nc")
        self.assertEqual(len(screen.unknown), 2)


class ProgramsInATerminal(ScratchTest):
    """tests/terminal.py with a small program."""

    PROGRAM = """if True:
        import os, sys
        size = os.get_terminal_size()
        print(f"{size.columns} x {size.lines}, {sys.stdin.isatty()}, {os.environ['FRUIT']}")
        name = input("Name? ")
        print(f"Hello {name}")
        while name != "stop":
            name = input()
        print("\\n".join(f"line {n}" for n in range(2000)))
        sys.exit(3)
    """

    def run_program(self) -> Terminal:
        env = {**os.environ, "FRUIT": "plum", "PYTHONIOENCODING": "utf-8"}
        return Terminal([sys.executable, "-c", self.PROGRAM], self.dir, env, columns=50, rows=10, timeout=30)

    def test_keys_screen_and_exit_code(self):
        with self.run_program() as terminal:
            terminal.wait_for("50 x 10, True, plum")
            terminal.wait_for("Name?")
            terminal.press("Zoë\r")
            terminal.wait_for("Hello Zoë")
            terminal.press("stop\r")
            self.assertEqual(terminal.wait_for_exit(), 3)
            self.assertIn("line 1999", terminal.text())  # the last output has arrived, too

    def test_a_program_that_still_runs_is_ended(self):
        with self.run_program() as terminal:
            terminal.wait_for("Name?")
        self.assertIsNotNone(terminal.program.exit_code())

    def test_waiting_in_vain_shows_the_screen(self):
        with self.run_program() as terminal:
            terminal.wait_for("Name?")
            terminal.timeout = 0.2
            with self.assertRaises(AssertionError) as raised:
                terminal.wait_for("a cherry")
        self.assertIn("waited 0.2 s for 'a cherry'. The screen:\n50 x 10, True, plum\nName?", str(raised.exception))


class RunTests(ScratchTest):
    """tests/run_tests.py with a small program that behaves like the C++ test program."""

    PROGRAM = """if True:
        import os, subprocess, sys, time
        names = "passes skips meets_first meets_second fails crashes says_nothing hangs leaves_a_program".split()
        if sys.argv[1:] == ["--list"]:
            sys.exit(print("\\n".join(names)))
        name, = sys.argv[1:]
        shared, own = os.environ["SHARED"], os.environ["TMPDIR"]
        open(os.path.join(own, "own-file"), "x").close()  # fails if another test has the same folder
        print("Running 1 of 9 tests on test/test...", flush=True)
        if name.startswith("meets"):  # each of the two waits until the other one runs
            open(os.path.join(shared, name), "w").close()
            other = "meets_second" if name == "meets_first" else "meets_first"
            while not os.path.exists(os.path.join(shared, other)):
                time.sleep(0.05)
        elif name == "crashes":
            os._exit(3)
        elif name == "says_nothing":
            sys.exit(0)
        elif name == "hangs":
            open(os.path.join(shared, name), "w").close()
            time.sleep(60)
        elif name == "leaves_a_program":
            subprocess.Popen([sys.executable, "-c", "import time; time.sleep(8)"], stdin=subprocess.DEVNULL)
        elif name == "fails":
            print("  FAIL [tests/x.cpp:1]: 1 == 2")
        result = {"fails": "FAIL", "skips": "SKIP"}.get(name, "PASS")
        print(f"  {result} {name}" + (" (partly: a reason)" if result == "SKIP" else ""))
        print(f"\\nSummary: {int(result == 'PASS')} passed, {int(result == 'FAIL')} failed, 0 skipped")
        sys.exit(result == "FAIL")
    """

    def setUp(self):
        super().setUp()
        write(self.path("program.py"), self.PROGRAM)
        for name in ("shared", "tmp"):
            os.makedirs(self.path(name))
        folder = self.path("tmp")
        self.env = {"SHARED": self.path("shared"), "TMPDIR": folder, "TEMP": folder, "TMP": folder}
        self.command = [sys.executable, os.path.join(ROOT, "tests", "run_tests.py"), "--loader",
                        sys.executable, self.path("program.py")]

    def run_tests(self, *args: str) -> tuple:
        return self.run_script([*self.command, *args], self.env)

    def test_side_by_side(self):
        code, output = self.run_tests("-j2", "passes", "skips", "meets_first", "meets_second")
        self.assertEqual(code, 0, output)
        for line in ("PASS passes", "SKIP skips (partly: a reason)", "PASS meets_first", "PASS meets_second"):
            self.assertIn(f"  {line}", output)
        self.assertIn("Running 4 of 9 tests, 2 at a time", output)
        self.assertRegex(output, r"\nSummary: 3 passed, 0 failed, 1 skipped in ")
        self.assertEqual(output.count("Summary:"), 1)
        self.assertEqual(os.listdir(self.path("tmp")), [])

    def test_failures(self):
        code, output = self.run_tests("--timeout=5", "passes", "fails", "crashes", "says_nothing", "hangs")
        self.assertEqual(code, 1, output)
        self.assertIn("FAIL [tests/x.cpp:1]: 1 == 2\n  FAIL fails\n", output.replace("\r", ""))
        self.assertIn("FAIL crashes (ended with exit code 3)", output)
        self.assertIn("FAIL says_nothing (ended with exit code 0)", output)
        self.assertIn("FAIL hangs (stopped, because it wasn't done after 5 seconds)", output)
        self.assertIn("Summary: 1 passed, 4 failed, 0 skipped", output)
        # The folders of the failed tests are still there, and the list at the end says which is whose.
        for name in ("fails", "crashes", "says_nothing", "hangs"):
            folder = re.search(rf"^  {name}  (\S.*?)\r?$", output, re.M)[1]
            self.assertEqual(os.listdir(folder), ["own-file"])

    def test_does_not_wait_for_a_program_that_a_test_leaves_behind(self):
        start = time.monotonic()
        code, output = self.run_tests("leaves_a_program")
        self.assertEqual(code, 0, output)
        self.assertLess(time.monotonic() - start, 6)

    @unittest.skipIf(WINDOWS, "there, a signal can't be sent to only one program")
    def test_an_interrupt_stops_the_running_tests(self):
        run = subprocess.Popen([*self.command, "-j1", "hangs", "passes"], env={**os.environ, **self.env},
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                               # A shell may have turned the signal off for what it runs in the background,
                               # and then the script's Python wouldn't install its handler.
                               preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        while not os.path.exists(self.path("shared", "hangs")) and run.poll() is None:
            time.sleep(0.05)
        run.send_signal(signal.SIGINT)
        output = run.communicate(timeout=20)[0]
        self.assertIn("KeyboardInterrupt", output)  # so the signal didn't just end the script
        self.assertNotIn("PASS", output)

    def test_unknown_name(self):
        code, output = self.run_tests("passes", "nonsense")
        self.assertEqual(code, 2, output)
        self.assertIn("No test is named nonsense.", output)
        self.assertNotIn("PASS", output)


@unittest.skipIf(WINDOWS, "dependencies are fetched on Linux and macOS")
class FetchDeps(ScratchTest):
    """scripts/fetch_deps.sh with small archives of its own, from file:// addresses."""

    # name in the environment, archive, one file in it
    ARCHIVES = (
        ("COSMOCC", "cosmocc-1.zip", "bin/cosmoc++"),
        ("MBEDTLS", "mbedtls-1.tar.bz2", "mbedtls-1/library/aes.c"),
        ("YYJSON", "yyjson-1.tar.gz", "yyjson-1/src/yyjson.c"),
        ("MINIZ", "miniz-1.zip", "miniz.c"),
        ("SQLITE", "sqlite-amalgamation-1.zip", "sqlite-amalgamation-1/sqlite3.c"),
        ("QUICKJS", "quickjs-1.tar.gz", "quickjs-1/quickjs.c"),
        ("LIBGRAPHEME", "libgrapheme-1.tar.gz", "libgrapheme-1/gen/character.h"),
        ("CACERT", "cacert-1.pem", ""),
    )
    UNPACKED = ("third_party/cosmocc/bin/cosmoc++", "third_party/mbedtls/library/aes.c",
                "third_party/yyjson/src/yyjson.c", "third_party/miniz/miniz.c", "third_party/sqlite/sqlite3.c",
                "third_party/quickjs-ng/quickjs.c", "third_party/libgrapheme/gen/character.h",
                "assets/certs/cacert.pem")

    def setUp(self):
        super().setUp()
        os.makedirs(self.path("scripts"))
        shutil.copy(os.path.join(ROOT, "scripts", "fetch_deps.sh"), self.path("scripts"))
        os.makedirs(self.path("server"))
        self.env = {"CACERT_DATE": "1"}
        for variable, archive, member in self.ARCHIVES:
            self.make_archive(archive, member, "first")
            self.env[f"{variable}_VER"] = "1"
            self.env[f"{variable}_URL"] = "file://" + self.path("server", archive)
        self.list_checksums()

    def make_archive(self, archive: str, member: str, content: str) -> None:
        path = self.path("server", archive)
        data = f"{content} {archive}\n".encode() * 20
        if archive.endswith(".zip"):
            with zipfile.ZipFile(path, "w") as z:
                info = zipfile.ZipInfo(member)
                info.external_attr = 0o100755 << 16
                z.writestr(info, data)
        elif archive.endswith(".pem"):
            with open(path, "wb") as f:
                f.write(data)
        else:
            with tarfile.open(path, "w:" + archive.rsplit(".", 1)[1]) as t:
                info = tarfile.TarInfo(member)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))

    def list_checksums(self, leave_out: str = "") -> None:
        lines = []
        for _, archive, _ in self.ARCHIVES:
            with open(self.path("server", archive), "rb") as f:
                lines.append(f"{hashlib.sha256(f.read()).hexdigest()}  {archive}\n")
        write(self.path("scripts", "deps.sha256"), "".join(line for line in lines if leave_out not in line.split()))

    def fetch(self) -> tuple:
        return self.run_script(["bash", self.path("scripts", "fetch_deps.sh")], self.env)

    def test_unpacks_everything_once(self):
        code, output = self.fetch()
        self.assertEqual(code, 0, output)
        for name in self.UNPACKED:
            self.assertIn("first", read(self.path(name)), name)
        shutil.rmtree(self.path("server"))  # a second download would fail
        code, output = self.fetch()
        self.assertEqual(code, 0, output)
        shutil.rmtree(self.path("third_party", ".cache"))
        code, output = self.fetch()
        self.assertEqual(code, 0, output)

    def test_changed_byte_in_a_cached_file(self):
        self.assertEqual(self.fetch()[0], 0)
        for _, archive, _ in self.ARCHIVES:
            with self.subTest(archive):
                cached = self.path("third_party", ".cache", archive)
                change_one_byte(cached)
                code, output = self.fetch()
                self.assertNotEqual(code, 0, output)
                self.assertIn(archive, output)
                self.assertIn("SHA-256", output)
                change_one_byte(cached)

    def test_changed_byte_in_a_download(self):
        for (_, archive, _), unpacked in zip(self.ARCHIVES, self.UNPACKED):
            with self.subTest(archive):
                served = self.path("server", archive)
                change_one_byte(served)
                code, output = self.fetch()
                self.assertNotEqual(code, 0, output)
                self.assertIn(archive, output)
                self.assertFalse(os.path.exists(self.path(unpacked)))
                self.assertFalse(os.path.exists(self.path("third_party", ".cache", archive)))
                change_one_byte(served)

    def test_file_without_a_checksum(self):
        for _, archive, _ in self.ARCHIVES:
            with self.subTest(archive):
                self.list_checksums(leave_out=archive)
                code, output = self.fetch()
                self.assertNotEqual(code, 0, output)
                self.assertIn(archive, output)

    def test_new_version_replaces_the_old_one(self):
        self.assertEqual(self.fetch()[0], 0)
        shutil.rmtree(self.path("third_party", ".cache"))
        for _, archive, member in self.ARCHIVES:
            self.make_archive(archive, member, "second")
        self.list_checksums()
        code, output = self.fetch()
        self.assertEqual(code, 0, output)
        for name in self.UNPACKED:
            self.assertIn("second", read(self.path(name)), name)


@unittest.skipIf(WINDOWS, "releases are linked on Linux and macOS")
class LinkCompact(ScratchTest):
    """scripts/link_compact.py with stand-ins for the tools of cosmocc. A program is a list of its architectures."""

    TOOLS = {
        "x86_64-linux-cosmo-g++": 'echo x86_64 > "$2"',
        "aarch64-linux-cosmo-g++": 'echo aarch64 > "$2"',
        "fixupobj": "true",
        "apelink": 'while [ "$1" != -o ]; do shift; done; out=$2; shift 2; cat "$@" > "$out"',
        # Like the real one, it fails for a file without a Windows header.
        "pecheck": '[ "$1" = --help ] || { grep -q x86_64 "$1" && touch "$CHECKED"; }',
    }

    def test_checks_the_windows_header_where_there_is_one(self):
        tools = self.path("cosmocc", "bin")
        for name, script in self.TOOLS.items():
            write(os.path.join(tools, name), "#!/bin/sh\n" + script + "\n", executable=True)
        for name in ("x86_64-linux-cosmo/lib/tiny/ape.lds", "aarch64-linux-cosmo/lib/tiny/aarch64.lds"):
            write(self.path("cosmocc", name), "SECTIONS\n{\n}\n")
        for mode, parts in (("x86_64", "x86_64\n"), ("aarch64", "aarch64\n"), ("fat", "x86_64\naarch64\n")):
            with self.subTest(mode):
                program, checked = self.path(mode, "proteus.com"), self.path(mode, "checked")
                code, output = self.run_script(
                    [sys.executable, os.path.join(ROOT, "scripts", "link_compact.py"), "--cosmo-bin", tools, "--mode", mode,
                     "--work-dir", self.path(mode, "work"), "-o", program, "main.o"], {"CHECKED": checked})
                self.assertEqual(code, 0, output)
                self.assertEqual(read(program), parts)
                self.assertEqual(os.path.exists(checked), mode != "aarch64")


class CheckDocs(ScratchTest):
    """scripts/check_docs.py, which compares the numbers in the docs with the real ones."""

    DOCS = {
        "README.md": "Single ~5.3 MiB zero-dependency\n"
                     "| **proteus** *(fat, direct loader)* | **5.5 MB** | **11.2 ms** | **4.9 MB** |\n"
                     "make test   # Run unit & integration suite (56 tests)\n",
        "CONTRIBUTING.md": "make test   # Run unit & integration test suite (56 tests)\n",
        "docs/BUILDING.md": "| Build and run the full unit & integration suite (**56 tests**) |\n"
                            "| Compact fat universal APE (~5.29 MiB / 5.55 MB) |\n"
                            "The 56-test suite in\n",
        "docs/ARCHITECTURE.md": "`build/proteus.com`: **5.29 MiB / 5.55 MB**.\n",
    }
    TESTS, SIZE = 56, 5546204

    def problems(self, tests: int = TESTS, size: int = SIZE, **changes: str) -> list:
        for name, text in {**self.DOCS, **changes}.items():
            write(self.path(name), text)
        return check_docs.problems(self.dir, tests, size)

    def test_right_numbers(self):
        self.assertEqual(self.problems(), [])

    def test_other_test_count(self):
        found = self.problems(tests=57)
        self.assertEqual([line.split(": ")[0] for line in found],
                         ["README.md:3", "CONTRIBUTING.md:1", "docs/BUILDING.md:1", "docs/BUILDING.md:3"])
        self.assertIn("57", found[0])

    def test_size_is_compared_as_precisely_as_it_is_stated(self):
        self.assertEqual(self.problems(size=self.SIZE + 1), [])
        found = self.problems(size=5540000)
        self.assertEqual([line.split(" (in ")[0] for line in found],
                         ["docs/BUILDING.md:2: 5.29 MiB should be 5.28 MiB", "docs/BUILDING.md:2: 5.55 MB should be 5.54 MB",
                          "docs/ARCHITECTURE.md:1: 5.29 MiB should be 5.28 MiB", "docs/ARCHITECTURE.md:1: 5.55 MB should be 5.54 MB"])
        self.assertEqual(len(self.problems(size=4800000)), 6)

    def test_number_that_is_gone(self):
        found = self.problems(**{"CONTRIBUTING.md": "make test\n"})
        self.assertEqual(len(found), 1, found)
        self.assertIn("CONTRIBUTING.md", found[0])

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "docs")), "needs the docs")
    def test_every_number_is_found_in_the_real_docs(self):
        # Only whether they are there. If they are right is for the release workflow to say.
        self.assertEqual([line for line in check_docs.problems(ROOT, 0, 0) if "check_docs.py" in line], [])


class Headers(unittest.TestCase):
    """Some headers of C++ bring its streams and their languages into the program, about 300 KB."""

    HEAVY = re.compile(r"^\s*#\s*include\s*<(sstream|iostream|fstream|iomanip|regex|locale|format)>", re.MULTILINE)

    def test_the_program_uses_no_streams(self):
        found = []
        for folder, _, names in os.walk(os.path.join(ROOT, "src")):
            for name in names:
                if name.endswith((".cpp", ".hpp")) and self.HEAVY.search(read(os.path.join(folder, name))):
                    found.append(name)
        self.assertEqual(found, [])


class DefaultModels(unittest.TestCase):
    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "docs")), "needs the docs")
    def test_docs_name_the_models_of_the_bundled_config(self):
        docs = read(os.path.join(ROOT, "docs", "CONFIGURATION.md"))
        config = json.loads(read(os.path.join(ROOT, "assets", "config.json")))
        for name, provider in config["providers"].items():
            with self.subTest(provider=name):
                self.assertIn(f"| `{name}` | `{provider['model']}` |", docs)


if __name__ == "__main__":
    unittest.main()
