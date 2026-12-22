#!/usr/bin/env python3
"""Tests of the scripts that build and check Proteus. `make test` runs them after the C++ tests."""

import atexit
import contextlib
import functools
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


class Builder(ScratchTest):
    """The builder scripts only change or delete the server when they know that they may."""

    def setUp(self):
        super().setUp()
        self.log = self.path("hcloud.log")
        write(self.log, "")
        for name in ("key", "key.pub"):
            write(self.path(name), "ssh-ed25519 test\n")
        # Programs that stand in for the real ones. This hcloud only writes down how it is called.
        if WINDOWS:
            os.makedirs(self.path("AppData", "Local"))  # without it, PowerShell leaves files in the current folder
            self.write_server("192.0.2.1")
            write(self.path("bin", "hcloud.cmd"),
                  '@echo off\necho %* >> "%HCLOUD_LOG%"\n'
                  'if not "%1 %2"=="server describe" exit /b 0\n'
                  'if "%SERVER_EXISTS%"=="no" exit /b 1\n'
                  'type "%~dp0server.json"\n')
            shutil.copy(self.curl_exe(), self.path("bin", "curl.exe"))
        else:
            write(self.path("bin", "hcloud"), executable=True, content=
                  '#!/bin/sh\necho "$@" >> "$HCLOUD_LOG"\n'
                  'if [ "$1 $2" = "server ip" ] && [ "$SERVER_EXISTS" = yes ]; then echo 192.0.2.1; fi\n')
            write(self.path("bin", "curl"), '#!/bin/sh\n[ -n "$ADDRESS" ] && echo "$ADDRESS"\n', executable=True)
            write(self.path("bin", "ssh"), executable=True, content=  # it keeps the last command
                  '#!/bin/sh\nfor last; do :; done\nprintf "%s" "$last" > "$HOME/last-command"\n'
                  'cat > /dev/null\nexit "${SSH_RESULT:-0}"\n')
            write(self.path("bin", "flock"), "#!/bin/sh\nexit 0\n", executable=True)

    @staticmethod
    @functools.cache
    def curl_exe() -> str:
        """Windows needs a real program as the stand-in for curl.exe. This one prints %ADDRESS%."""
        folder = tempfile.mkdtemp()
        atexit.register(shutil.rmtree, folder, ignore_errors=True)
        code = ('class P { static void Main() {'
                ' System.Console.Write(System.Environment.GetEnvironmentVariable("ADDRESS")); } }')
        subprocess.run(["powershell", "-NoProfile", "-Command", "Add-Type -OutputType ConsoleApplication "
                        f"-OutputAssembly '{folder}\\curl.exe' -TypeDefinition '{code}'"], check=True)
        return os.path.join(folder, "curl.exe")

    def write_server(self, address: str) -> None:
        """What hcloud says about the server on Windows. It is old enough for the reaper."""
        server = {"id": 7, "created": "2026-01-01T00:00:00Z", "server_type": {"name": "test"},
                  "location": {"name": "test"}, "public_net": {"ipv4": {"ip": address}}}
        write(self.path("bin", "server.json"), json.dumps(server))

    def run_builder(self, server_exists: str, address: str = "", command: str = "up", **more_env) -> tuple:
        write(self.log, "")
        env = {"HOME": self.dir, "USERPROFILE": self.dir, "HETZNER_SSH_KEY": self.path("key"),
               "HCLOUD_LOG": self.log, "SERVER_EXISTS": server_exists, "ADDRESS": address,
               **more_env}
        if WINDOWS:
            system = os.path.join(os.environ["SystemRoot"], "System32")
            env["PATH"] = os.pathsep.join([self.path("bin"), system, os.path.join(system, "OpenSSH")])
            shell = [os.path.join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile",
                     "-ExecutionPolicy", "Bypass", "-File", os.path.join(ROOT, "scripts", "hetzner_build.ps1")]
        else:
            env["PATH"] = self.path("bin") + os.pathsep + os.environ["PATH"]
            shell = ["bash", os.path.join(ROOT, "scripts", "hetzner_build.sh")]
        code, output = self.run_script([*shell, command], env)
        return code, output, read(self.log)

    def test_unknown_address(self):
        for server_exists in ("yes", "no"):
            with self.subTest(server_exists=server_exists):
                code, output, calls = self.run_builder(server_exists)
                self.assertNotEqual(code, 0, output)
                self.assertIn("address", output)
                self.assertIn("server", calls)
                self.assertNotIn("create", calls)
                self.assertNotIn("replace-rules", calls)

    def test_known_address(self):
        code, output, calls = self.run_builder("yes", address="192.0.2.7")
        self.assertEqual(code, 0, output)
        self.assertIn("firewall replace-rules", calls)
        self.assertIn("192.0.2.7/32", output)

    def test_no_answer(self):
        """Perhaps this machine has a new address. If that isn't it, `down` keeps the server."""
        if WINDOWS:
            self.write_server("builder.invalid")
        for address in ("192.0.2.7", ""):
            for command in ("down", "sync"):
                with self.subTest(address=address, command=command):
                    code, output, calls = self.run_builder("yes", address, command, SSH_RESULT="255")
                    self.assertEqual("firewall replace-rules" in calls, address != "", output)
                    self.assertNotIn("delete", calls)
                    if command == "down":
                        self.assertEqual(code, 0, output)
                        self.assertIn("doesn't answer", output)

    def server_parts(self) -> dict:
        """What each script runs on the server for `test`, with all paths moved into self.dir."""
        self.run_builder("yes", command="test", HETZNER_WORKSPACE="w")
        parts = {"hetzner_build.sh": read(self.path("last-command"))}
        source = read(os.path.join(ROOT, "scripts", "hetzner_build.ps1"))
        part = source[source.index("$buildCmd = @'\n") + len("$buildCmd = @'\n"):]
        for name, value in (("REMOTE_WS", "/mnt/proteus/workspaces/w"), ("WS_SLUG", "w"), ("MAKE_TARGET", "test")):
            part = part.replace(name + "_PLACEHOLDER", value)
        parts["hetzner_build.ps1"] = part[:part.index("\n'@")]

        os.makedirs(self.path("tmp"))
        write(self.path("mnt", "proteus", "shared", "third_party", "cosmocc", "bin", "cosmoc++"), "", executable=True)
        write(self.path("server", "nproc"), "#!/bin/sh\necho 8\n", executable=True)
        for script, part in parts.items():
            for path in ("/tmp/", "/mnt/proteus", "/proc/meminfo"):
                part = part.replace(path, self.dir + path)
            parts[script] = part.replace("sleep 2\n", "sleep 0.1\n")
        return parts

    def start_server_part(self, script: str, part: str, make: str, free_gb: int = 15) -> subprocess.Popen:
        write(self.path("server", "make"), "#!/bin/sh\n" + make, executable=True)
        write(self.path("proc", "meminfo"), f"MemTotal: 16000000 kB\nMemAvailable: {free_gb * 1048576 + 9} kB\n")
        path = self.path("server") + os.pathsep + os.environ["PATH"]
        through_stdin = script.endswith(".ps1")  # the other script sends its part as an argument
        run = subprocess.Popen(["bash", "-s"] if through_stdin else ["bash", "-c", part], text=True,
                               env={**os.environ, "PATH": path},
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if through_stdin:
            run.stdin.write(part)
        run.stdin.close()
        run.stdin = None
        return run

    @unittest.skipUnless(sys.platform == "linux", "this part of the scripts runs on the Linux server")
    def test_server_jobs_and_folders(self):
        for script, part in self.server_parts().items():
            for free_gb, jobs in ((15, 8), (5, 5), (0, 2)):
                with self.subTest(script=script, free_gb=free_gb):
                    running = f"proteus-run-{os.getpid()}"
                    for name in (running, "proteus-run-99999999"):  # no process has the second number
                        os.makedirs(self.path("tmp", name), exist_ok=True)
                    make = 'echo "make $*, own folder: $(ls -d "$TMPDIR")"\n'
                    run = self.start_server_part(script, part, make, free_gb)
                    output = run.communicate(timeout=60)[0]
                    self.assertEqual(run.returncode, 0, output)
                    self.assertRegex(output, rf"make -j{jobs} test, own folder: /\S+/proteus-run-{run.pid}\n")
                    self.assertEqual([n for n in os.listdir(self.path("tmp")) if "-run-" in n], [running])
                    self.assertEqual(os.listdir(self.path("tmp", "proteus-active-jobs")), [])

    @unittest.skipUnless(sys.platform == "linux", "this part of the scripts runs on the Linux server")
    def test_server_runs_two_builds_at_once(self):
        import fcntl
        for script, part in self.server_parts().items():
            with self.subTest(script=script), contextlib.ExitStack() as files:
                first, second = (files.enter_context(open(self.path("tmp", f"proteus-build-{n}.lock"), "w"))
                                 for n in "12")
                for place in (first, second):
                    fcntl.flock(place, fcntl.LOCK_EX)
                # This make says whether a place was free, and leaves a program behind.
                free = self.path("free")
                run = self.start_server_part(script, part, f'ls {free}\nsleep 20 > /dev/null 2>&1 &\necho "left $!"\n')
                output = run.stdout.readline()
                while "Two other builds are running" not in output:
                    self.assertIsNone(run.poll(), output)
                    output += run.stdout.readline()
                time.sleep(0.5)
                write(free, "")
                fcntl.flock(second, fcntl.LOCK_UN)
                output += run.communicate(timeout=60)[0]
                os.remove(free)
                fcntl.flock(second, fcntl.LOCK_EX | fcntl.LOCK_NB)  # fails if the program still holds the place
                os.kill(int(re.search(r"left (\d+)", output)[1]), signal.SIGKILL)
                self.assertEqual(run.returncode, 0, output)
                self.assertIn(f"\n{free}\n", output)

    @unittest.skipUnless(sys.platform == "linux", "this part of the scripts runs on the Linux server")
    def test_server_reports_a_failed_build(self):
        for script, part in self.server_parts().items():
            with self.subTest(script=script):
                run = self.start_server_part(script, part, "cat > /dev/null\nexit 2\n")  # a test may read stdin
                output = run.communicate(timeout=30)[0]
                self.assertEqual(run.returncode, 2, output)

    @unittest.skipUnless(sys.platform == "linux", "this part of the scripts runs on the Linux server")
    def test_server_stops_a_build_that_hangs(self):
        for script, part in self.server_parts().items():
            with self.subTest(script=script):
                self.assertIn(" 30m make ", part)
                run = self.start_server_part(script, part.replace(" 30m make ", " 1s make "), "sleep 60\n")
                output = run.communicate(timeout=30)[0]
                self.assertEqual(run.returncode, 124, output)
                self.assertIn("wasn't done after 30 minutes", output)

    @unittest.skipUnless(WINDOWS, "only the PowerShell script deletes a server that doesn't answer")
    def test_reaper(self):
        """Runs Invoke-Reap with stand-ins for the functions that ask Hetzner and the server."""
        write(self.path("reap.ps1"), r"""
            param($Script, $UnreachableFile)
            $ErrorActionPreference = "Stop"
            $OrphanMinutes = 45; $IdleMinutes = 25
            $tree = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
            $tree.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
                Where-Object { @("Invoke-Reap", "Get-UnreachableMinutes") -contains $_.Name } |
                ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }
            function Get-ServerInfo { @{ id = 7; public_net = @{ ipv4 = @{ ip = "192.0.2.1" } } } }
            function Get-RemoteActivityState { @{ Reachable = $idle -ge 0; Active = $active; IdleSecs = 60 * $idle } }
            function Stop-Builder { param([switch]$ForceStop, $Reason) $script:result = "deleted" }
            function Write-ReaperLog {}
            foreach ($line in $input) {
                $before, [int]$idle, $active = $line -split ";"
                $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
                $id, $first, $last = $before -split " "
                Remove-Item $UnreachableFile -ErrorAction SilentlyContinue
                if ($last) { $before = "$id $($now - 60 * $first) $($now - 60 * $last)" }
                if ($before) { Set-Content $UnreachableFile $before }
                $result = "kept"
                Invoke-Reap 6> $null
                $id, $first, $last = "$(Get-Content $UnreachableFile -ErrorAction SilentlyContinue)" -split " "
                "$result, " + $(if ($last) { "missed for $([math]::Round(($last - $first) / 60)) min" } else { "no miss" })
            }""")
        cases = (
            # server id and minutes since the first and the last miss; idle minutes (-1: no answer); active builds
            (";-1;", "kept, missed for 0 min"),
            ("7 44 14;-1;", "kept, missed for 44 min"),
            ("7 46 14;-1;", "deleted, missed for 46 min"),
            ("7 46 46;-1;", "kept, missed for 0 min"),  # nobody checked in between
            ("6 99 14;-1;", "kept, missed for 0 min"),  # that was another server
            ("damaged;-1;", "kept, missed for 0 min"),
            ("7 44 14;3;", "kept, no miss"),
            (";24;", "kept, no miss"),
            (";26;", "deleted, no miss"),
            (";26;w(pid=1)", "kept, no miss"),
        )
        powershell = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        result = subprocess.run([powershell, "-NoProfile", "-ExecutionPolicy", "Bypass",
                                 "-File", self.path("reap.ps1"),
                                 os.path.join(ROOT, "scripts", "hetzner_build.ps1"), self.path("unreachable.txt")],
                                input="\n".join(case for case, _ in cases), text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=60)
        self.assertEqual(result.stdout.splitlines(), [expected for _, expected in cases])

    @unittest.skipUnless(WINDOWS, "only the PowerShell script deletes a server that doesn't answer")
    def test_reap_deletes_the_server(self):
        self.write_server("builder.invalid")
        now = int(time.time())
        write(self.path(".proteus", "hetzner-unreachable.txt"), f"7 {now - 46 * 60} {now - 14 * 60}\n")
        code, output, calls = self.run_builder("yes", command="reap")
        self.assertEqual(code, 0, output)
        self.assertIn("server delete", calls)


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


if __name__ == "__main__":
    unittest.main()
