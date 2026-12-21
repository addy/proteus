#!/usr/bin/env python3
"""Tests of the scripts that build and check Proteus. `make test` runs them after the C++ tests."""

import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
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


class BuilderAddress(ScratchTest):
    """The builder scripts limit SSH to this machine's address. Without it, they change nothing."""

    def setUp(self):
        super().setUp()
        self.log = self.path("hcloud.log")
        write(self.log, "")
        for name in ("key", "key.pub"):
            write(self.path(name), "ssh-ed25519 test\n")
        # Programs that stand in for the real ones. This hcloud only writes down how it is called.
        if WINDOWS:
            os.makedirs(self.path("AppData", "Local"))  # without it, PowerShell leaves files in the current folder
            server = {"server_type": {"name": "test"}, "location": {"name": "test"},
                      "public_net": {"ipv4": {"ip": "192.0.2.1"}}}
            write(self.path("bin", "server.json"), json.dumps(server))
            write(self.path("bin", "hcloud.cmd"),
                  '@echo off\necho %* >> "%HCLOUD_LOG%"\n'
                  'if not "%1 %2"=="server describe" exit /b 0\n'
                  'if "%SERVER_EXISTS%"=="no" exit /b 1\n'
                  'type "%~dp0server.json"\n')
        else:
            write(self.path("bin", "hcloud"), executable=True, content=
                  '#!/bin/sh\necho "$@" >> "$HCLOUD_LOG"\n'
                  'if [ "$1 $2" = "server ip" ] && [ "$SERVER_EXISTS" = yes ]; then echo 192.0.2.1; fi\n')
            write(self.path("bin", "curl"), '#!/bin/sh\n[ -n "$ADDRESS" ] && echo "$ADDRESS"\n', executable=True)
            write(self.path("bin", "ssh"), "#!/bin/sh\nexit 0\n", executable=True)
            write(self.path("bin", "flock"), "#!/bin/sh\nexit 0\n", executable=True)

    def run_builder(self, server_exists: str, address: str = "") -> tuple:
        write(self.log, "")
        env = {"HOME": self.dir, "USERPROFILE": self.dir, "HETZNER_SSH_KEY": self.path("key"),
               "HCLOUD_LOG": self.log, "SERVER_EXISTS": server_exists, "ADDRESS": address,
               "HTTPS_PROXY": "http://127.0.0.1:1"}  # on Windows, the script starts the real curl.exe
        if WINDOWS:
            system = os.path.join(os.environ["SystemRoot"], "System32")
            env["PATH"] = os.pathsep.join([self.path("bin"), system, os.path.join(system, "OpenSSH")])
            command = [os.path.join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile",
                       "-ExecutionPolicy", "Bypass", "-File", os.path.join(ROOT, "scripts", "hetzner_build.ps1"), "up"]
        else:
            env["PATH"] = self.path("bin") + os.pathsep + os.environ["PATH"]
            command = ["bash", os.path.join(ROOT, "scripts", "hetzner_build.sh"), "up"]
        code, output = self.run_script(command, env)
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

    @unittest.skipIf(WINDOWS, "needs a stand-in for curl.exe")
    def test_known_address(self):
        code, output, calls = self.run_builder("yes", address="192.0.2.7")
        self.assertEqual(code, 0, output)
        self.assertIn("firewall replace-rules", calls)
        self.assertIn("192.0.2.7/32", output)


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
