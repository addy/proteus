#!/usr/bin/env python3
"""Quick checks of a finished Proteus program on Linux, macOS and Windows.

    python3 tests/smoke.py build/proteus.com                 # all checks
    python3 tests/smoke.py build/proteus.com glob_braces     # only this one

Every check uses the program the way a shell, a script or an MCP client does. It needs only Python's
standard library: no compiler, no network and no API key. The program gets an empty home folder and
none of the caller's environment variables, so it can't reach real settings or accounts.
"""

from __future__ import annotations

import argparse
import faulthandler
import http.server
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

SYSTEM = "windows" if os.name == "nt" else "macos" if sys.platform == "darwin" else "linux"
WINDOWS = ("windows",)
EVERYWHERE = ("linux", "macos", "windows")

# Checks that fail today, the systems they fail on, and the branch that will fix them, such as
# "name_of_the_check": (WINDOWS, "branch"). A check that passes although it is listed here fails the run,
# so the list can only get shorter.
EXPECTED_FAILURES = {}

TIMEOUT = 60  # seconds, for every start of the program and every reply
CHECKS = []


class Skip(Exception):
    """Raised by a check that this system can't run. The message is the reason."""


def check(function):
    CHECKS.append(function)
    return function


class Sandbox:
    """A workspace for one check, and the program to run in it."""

    def __init__(self, program: str, root: str, name: str):
        self.program = program
        self.workspace = os.path.join(root, name)
        # The .git folder keeps Proteus from looking for project files further up.
        os.makedirs(os.path.join(self.workspace, ".git"))
        self.home = os.path.join(root, "home")
        self.app_data = os.path.join(self.home, "AppData", "Roaming")
        self.local_app_data = os.path.join(self.home, "AppData", "Local")
        self.temp = os.path.join(root, "temp")
        for folder in (self.app_data, self.local_app_data, self.temp):
            os.makedirs(folder, exist_ok=True)

    def path(self, name: str) -> str:
        return os.path.join(self.workspace, name)

    def write(self, name: str, content: bytes) -> None:
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
        with open(self.path(name), "wb") as f:
            f.write(content)

    def read(self, name: str) -> bytes:
        with open(self.path(name), "rb") as f:
            return f.read()

    def environment(self, first_path_entry: str = "") -> dict[str, str]:
        if SYSTEM == "windows":
            keep = ("SystemRoot", "SystemDrive", "ComSpec", "PATHEXT", "ProgramData", "ProgramFiles")
            env = {name: os.environ[name] for name in keep if name in os.environ}
            root = os.environ["SystemRoot"]
            folders = [rf"{root}\System32", root, rf"{root}\System32\Wbem",
                       rf"{root}\System32\WindowsPowerShell\v1.0", rf"{root}\System32\OpenSSH"]
        else:
            env = {"TERM": "xterm-256color"}
            folders = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        # Only the system's own folders, so that the results don't depend on what else is installed.
        env["PATH"] = os.pathsep.join(([first_path_entry] if first_path_entry else []) + folders)
        env.update(HOME=self.home, USERPROFILE=self.home, APPDATA=self.app_data,
                   LOCALAPPDATA=self.local_app_data, TMPDIR=self.temp, TEMP=self.temp, TMP=self.temp)
        return env

    def command(self, *args: str) -> list[str]:
        # The program file is also a shell script. Linux and macOS may not be able to start it directly.
        return ([] if SYSTEM == "windows" else ["/bin/sh"]) + [self.program, *args]

    def run(self, *args: str) -> tuple[int, str]:
        """Runs the program to its end. Returns its exit code and everything it printed."""
        with tempfile.TemporaryFile() as output:
            code = subprocess.run(self.command(*args), cwd=self.workspace, env=self.environment(),
                                  stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                  timeout=TIMEOUT).returncode
            output.seek(0)
            return code, output.read().decode("utf-8", "replace")

    def serve(self, *args: str, first_path_entry: str = "") -> McpClient:
        return McpClient(self.command("serve-mcp", "--yolo", "--allow-shell", *args), self.workspace,
                         self.environment(first_path_entry))


class McpClient:
    """Talks to `proteus serve-mcp` over its standard input and output."""

    def __init__(self, command: list[str], folder: str, env: dict[str, str]):
        self.process = subprocess.Popen(command, cwd=folder, env=env, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.lines: queue.Queue[bytes] = queue.Queue()
        self.last_id = 0
        threading.Thread(target=self._read_lines, daemon=True).start()

    def _read_lines(self) -> None:
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(b"")

    def __enter__(self) -> McpClient:
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "smoke", "version": "1"}})
        return self

    def __exit__(self, error, *_) -> None:
        if error:
            self.process.kill()
            self.process.wait()
        else:
            self.close()

    def request(self, method: str, params: dict) -> dict:
        self.last_id += 1
        message = {"jsonrpc": "2.0", "id": self.last_id, "method": method, "params": params}
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()
        while True:
            try:
                line = self.lines.get(timeout=TIMEOUT)
            except queue.Empty:
                raise AssertionError(f"no answer to {method} within {TIMEOUT} s") from None
            assert line, f"serve-mcp ended during {method}"
            reply = json.loads(line.decode("utf-8"))
            if reply.get("id") == self.last_id:
                assert "result" in reply, reply
                return reply["result"]

    def call(self, tool: str, **arguments) -> tuple[str, bool]:
        """Calls a tool. Returns the text of its answer and whether that is an error."""
        result = self.request("tools/call", {"name": tool, "arguments": arguments})
        return "".join(part.get("text", "") for part in result["content"]), result.get("isError", False)

    def close(self) -> int:
        """Closes the server's input, which is how MCP clients end it. Returns the exit code."""
        self.process.stdin.close()
        try:
            return self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            raise AssertionError("serve-mcp was still running 10 s after its input closed") from None


def call_tool(name: str, **arguments) -> dict:
    """What a model says when it calls a tool."""
    function = {"name": name, "arguments": json.dumps(arguments)}
    return {"tool_calls": [{"index": 0, "id": "call_1", "type": "function", "function": function}]}


class MockModel(http.server.BaseHTTPRequestHandler):
    """An OpenAI-style model. It asks to read note.txt, then says what it found there."""

    def answer(self, messages: list[dict]) -> dict:
        results = [m["content"] for m in messages if m["role"] == "tool"]
        if not results:
            return call_tool("read", path="note.txt")
        return {"content": "The note says PLUM." if "plum" in results[-1] else "The note is empty."}

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        delta = self.answer(request["messages"])
        choice = {"index": 0, "delta": delta, "finish_reason": "tool_calls" if "tool_calls" in delta else "stop"}
        body = f"data: {json.dumps({'choices': [choice]})}\n\ndata: [DONE]\n\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def start_mock_model(model: type[MockModel] = MockModel) -> list[str]:
    """Starts a mock model on a free port and returns the options that make Proteus use it."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), model)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return ["--provider", "openai", "--base-url", f"http://127.0.0.1:{server.server_port}/v1",
            "--model", "mock", "--api-key", "unused"]


# --- The program itself ---

@check
def version(box):
    """--version prints the version."""
    code, output = box.run("--version")
    assert code == 0 and re.match(r"proteus \d+\.\d+\.\d+ ", output), (code, output)


@check
def bundled_files(box):
    """The certificates and the system prompt are inside the program file."""
    code, output = box.run("--info")
    assert code == 0 and re.search(r"CA Bundle: *\[zip\]", output), (code, output)
    assert re.search(r"System Prompt: *\[zip\]", output), output


@check
def exit_code_of_an_error(box):
    """An error gives an exit code that every shell sees as one."""
    code, output = box.run("--no-such-option")
    assert 1 <= code <= 255, (code, output)


@check
def absolute_db_path(box):
    """--db takes an absolute path."""
    code, output = box.run("--db", box.path("state.db"), "--sessions")
    assert code == 0 and os.path.exists(box.path("state.db")), (code, output)


@check
def db_that_cant_be_opened(box):
    """A database named with --db that can't be opened is an error."""
    box.write("notes.txt", b"This is no database. " * 100)
    for command in (["--print", "What does the note say?", *start_mock_model()], ["--info"], ["serve-mcp"]):
        code, output = box.run(*command, "--db", box.path("notes.txt"))
        assert code == 1 and "Can't open the database" in output and "notes.txt" in output, (command[0], code, output)


@check
def prompt_with_a_tool_call(box):
    """--print sends a prompt, runs the tool the model asks for, and prints the answer."""
    box.write("note.txt", b"plum\n")
    code, output = box.run("--print", "What does the note say?", *start_mock_model())
    assert code == 0 and "The note says PLUM." in output, (code, output)


@check
def redirected_output(box):
    """Output and messages in one file leave each other alone, and what the file held before."""
    box.write("note.txt", b"plum\n")
    command = box.command("--print", "hi", *start_mock_model())
    with open(box.path("log.txt"), "wb") as log:
        log.write(b"An earlier line.\n")
        log.flush()
        code = subprocess.run(command, cwd=box.workspace, env=box.environment(), stdin=subprocess.DEVNULL,
                              stdout=log, stderr=subprocess.STDOUT, timeout=TIMEOUT).returncode
    text = box.read("log.txt").decode("utf-8", "replace")
    assert code == 0, (code, text)
    for part in ("An earlier line.", "[tool -> read]", "The note says PLUM."):
        assert part in text, (part, text)


@check
def project_folder_needs_trust(box):
    """A project's .proteus folder is used once the user has trusted it, and not before."""
    # The default limit of 10 seconds is too short on GitHub's Windows machines: PowerShell starts slowly there.
    hook = {"command": f"echo ran > '{box.path('ran.txt')}'", "timeoutMs": TIMEOUT * 1000}
    box.write(".proteus/hooks.json", json.dumps({"hooks": {"SessionStart": [hook]}}).encode())
    prompt = ("--print", "hi", *start_mock_model())
    code, output = box.run(*prompt)
    assert code == 0 and "--trust-project" in output, (code, output)
    assert not os.path.exists(box.path("ran.txt")), "the hook ran before the answer"
    code, output = box.run("trust")
    assert code == 0 and "ran.txt" in output, (code, output)  # it lists what the folder runs
    code, output = box.run(*prompt)
    assert code == 0 and os.path.exists(box.path("ran.txt")), (code, output)


@check
def terminal_interface(box):
    """The terminal interface sends a prompt, shows the answer and ends on Ctrl+C."""
    if SYSTEM == "windows":
        raise Skip("Python can't open a terminal of its own there")
    import fcntl
    import pty
    import struct
    import termios

    box.write("note.txt", b"plum\n")
    terminal, program_end = pty.openpty()
    fcntl.ioctl(program_end, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
    process = subprocess.Popen(box.command("--tui", *start_mock_model()), cwd=box.workspace,
                               env=box.environment(), stdin=program_end, stdout=program_end,
                               stderr=program_end, start_new_session=True)
    os.close(program_end)
    output = bytearray()

    def read_terminal() -> None:
        try:
            while chunk := os.read(terminal, 65536):
                output.extend(chunk)
        except OSError:
            pass  # this is how Linux reports that the program has closed the terminal

    def press(key: bytes, until) -> None:
        """Presses a key every second until the condition is true."""
        started = time.monotonic()
        presses = 0
        while not until():
            waited = time.monotonic() - started
            assert waited < TIMEOUT, (key, bytes(output[-500:]))
            if waited >= presses:
                os.write(terminal, key)
                presses += 1
            time.sleep(0.02)

    reader = threading.Thread(target=read_terminal, daemon=True)
    reader.start()
    redraw, interrupt = b"\x0c", b"\x03"  # Ctrl+L and Ctrl+C
    try:
        press(redraw, until=lambda: b"mock" in output)  # the name of the model
        os.write(terminal, b"hello")
        press(redraw, until=lambda: b"hello" in output)
        os.write(terminal, b"\r")
        press(redraw, until=lambda: b"PLUM" in output)
        press(interrupt, until=lambda: process.poll() is not None)
        assert process.returncode == 0, (process.returncode, bytes(output[-500:]))
    finally:
        process.kill()
        process.wait()
        reader.join(5)
        os.close(terminal)


# --- Tools, through serve-mcp ---

@check
def serve_mcp(box):
    """serve-mcp lists its tools and ends with exit code 0 when its input closes."""
    with box.serve() as mcp:
        tools = {tool["name"] for tool in mcp.request("tools/list", {})["tools"]}
        assert {"read", "edit", "write", "glob", "grep", "shell"} <= tools, tools
        code = mcp.close()
        assert code == 0, code


@check
def files(box):
    """write, edit and read work on a file."""
    with box.serve() as mcp:
        answer = mcp.call("write", path="a.txt", content="one\ntwo\n")
        assert not answer[1] and box.read("a.txt") == b"one\ntwo\n", answer
        answer = mcp.call("edit", path="a.txt", target="two", replacement="three")
        assert not answer[1] and box.read("a.txt") == b"one\nthree\n", answer
        box.write("b.txt", b"four\nfive\n")
        answer = mcp.call("read", path="b.txt")
        assert "2: five" in answer[0], answer


@check
def search(box):
    """grep and glob find a file."""
    box.write("src/a.txt", b"one needle\n")
    with box.serve() as mcp:
        for tool, pattern in (("grep", "needle"), ("glob", "**/*.txt")):
            answer = mcp.call(tool, pattern=pattern)
            assert "a.txt" in answer[0] and not answer[1], (tool, answer)


@check
def glob_braces(box):
    """glob understands {a,b}."""
    box.write("src/a.tsx", b"")
    with box.serve() as mcp:
        answer = mcp.call("glob", pattern="**/*.{ts,tsx}")
        assert "a.tsx" in answer[0], answer


@check
def read_latin1(box):
    """A file that isn't UTF-8 can be read, and the answer is still valid JSON."""
    box.write("latin1.txt", b"caf\xe9 needle\n")
    with box.serve() as mcp:
        answer = mcp.call("read", path="latin1.txt")
        assert "needle" in answer[0] and not answer[1], answer


@check
def shell(box):
    """shell runs a command and reports its output and exit code."""
    with box.serve() as mcp:
        answer = mcp.call("shell", command='echo "a b"')
        assert "a b" in answer[0] and not answer[1], answer
        answer = mcp.call("shell", command="exit 3")
        assert "exit_code: 3" in answer[0], answer


@check
def shell_missing_folder(box):
    """shell doesn't run a command if its folder doesn't exist."""
    with box.serve() as mcp:
        answer = mcp.call("shell", command="echo hi > ran.txt", cwd="no-such-folder")
        assert answer[1] and not os.path.exists(box.path("ran.txt")), answer


@check
def odd_path_entry(box):
    """shell works although the first entry of PATH isn't an absolute path."""
    with box.serve(first_path_entry="C" if SYSTEM == "windows" else "some/folder") as mcp:
        answer = mcp.call("shell", command="echo hi")
        assert "hi" in answer[0] and not answer[1], answer


@check
def saved_output(box):
    """Long output is saved in full, in the file that the answer names, and read opens it."""
    box.write("long.py", b"for i in range(4000): print('line', i, 'x' * 90)\n")
    with box.serve() as mcp:
        call_operator = "& " if SYSTEM == "windows" else ""
        text, _ = mcp.call("shell", command=f"{call_operator}'{sys.executable}' long.py")
        saved = re.search(r"full output saved to (.+?\.log)", text)
        assert saved, text[-500:]
        assert os.path.exists(saved[1]), f"{saved[1]} doesn't exist"
        with open(saved[1], encoding="utf-8") as f:
            content = f.read()
        assert "line 0 " in content and "line 3999 " in content, f"{len(content)} characters saved"
        answer = mcp.call("read", path=saved[1], offset=2000, limit=1)
        assert "line 1999 " in answer[0] and not answer[1], answer


@check
def leaving(box):
    """Proteus doesn't wait for a background task when it ends, and the task ends too."""
    box.write("work.py", b"import time\nfor _ in range(1200):\n    open('log', 'a').write('x')\n    time.sleep(0.05)\n")
    with box.serve() as mcp:
        # The shell ends at once, and the program that it has started goes on.
        command = (f"Start-Process -NoNewWindow '{sys.executable}' work.py; echo up" if SYSTEM == "windows"
                   else f"'{sys.executable}' work.py & echo up")
        answer = mcp.call("shell", command=command, background=True)
        for _ in range(TIMEOUT * 10):
            if os.path.exists(box.path("log")):
                break
            time.sleep(0.1)
        assert os.path.exists(box.path("log")), answer
    before = len(box.read("log"))
    time.sleep(0.5)
    assert len(box.read("log")) == before, "the task still runs"


@check
def leaving_a_subagent(box):
    """--print ends after the answer, although a subagent in the background isn't done."""
    requests = threading.Semaphore(0)

    class Model(MockModel):
        def answer(self, messages):
            if any(m["role"] == "user" and "Never stop." in str(m["content"]) for m in messages):
                requests.release()
                return call_tool("shell", command="echo busy", background=True)
            if not any(m["role"] == "tool" for m in messages):
                return call_tool("subagent", prompt="Never stop.", background=True)
            at_work = all(requests.acquire(timeout=TIMEOUT / 4) for _ in range(3))
            return {"content": "It is at work." if at_work else "It doesn't start."}

    code, output = box.run("--print", "Start a subagent.", "--yolo", *start_mock_model(Model))
    assert code == 0 and "It is at work." in output, (code, output)


@check
def mcp_server_that_fails(box):
    """An MCP server that doesn't start says why: in one line with --print, and in full with `mcp tools`."""
    box.write("server.py", b"import sys\nprint('Loading.', file=sys.stderr)\nsys.exit('Error: TOKEN is not set')\n")
    config = {"mcpServers": {"notes": {"command": sys.executable, "args": [box.path("server.py")]}}}
    box.write("servers.json", json.dumps(config).encode())
    error = "The server ended with exit code 1: Error: TOKEN is not set\n"
    code, output = box.run("--mcp-config", "servers.json", "--print", "Read note.txt.", *start_mock_model())
    assert code == 0 and f"Warning: MCP server notes isn't available: {error}" in output, (code, output)
    assert "Loading." not in output, output
    code, output = box.run("--mcp-config", "servers.json", "mcp", "tools")
    assert f"notes: {error}notes has printed:\n  Loading.\n  Error: TOKEN" in output, (code, output)


@check
def watch_pid(box):
    """A process that is watched by its PID runs to its end."""
    box.write("job.py", b"import time\ntime.sleep(3)\nopen('done.txt', 'w').close()\n")
    job = subprocess.Popen([sys.executable, "job.py"], cwd=box.workspace)
    with box.serve("--tools", "watch") as mcp:
        answer = mcp.call("watch", kind="exit", target=str(job.pid))
        job.wait(TIMEOUT)
        assert not answer[1] and os.path.exists(box.path("done.txt")), answer


# --- Running the checks ---

def run_checks(checks, make_sandbox, expected_failures=EXPECTED_FAILURES, system=SYSTEM) -> int:
    """Runs the checks and returns the exit code."""
    counts = {"PASS": 0, "SKIP": 0, "FAIL": 0, "KNOWN": 0, "FIXED": 0}
    for function in checks:
        name = function.__name__
        systems, branch = expected_failures.get(name, ((), ""))
        expected = system in systems
        try:
            function(make_sandbox(name))
            result, detail = "PASS", ""
            if expected:
                result, detail = "FIXED", "It works now: remove it from EXPECTED_FAILURES in tests/smoke.py."
        except Skip as reason:
            result, detail = "SKIP", str(reason)
        except Exception as error:  # whatever goes wrong, the other checks still run
            result, detail = "FAIL", f"{type(error).__name__}: {error}".replace("\n", " | ")[:1000]
            if expected:
                result, detail = "KNOWN", f"Expected until {branch} is merged. {detail[:200]}"
        counts[result] += 1
        print(f"  {result} {name}" + (f": {function.__doc__}\n        {detail}" if detail else ""))
    print(f"\nSummary: {counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped, "
          f"{counts['KNOWN']} failed as expected, {counts['FIXED']} passed unexpectedly")
    return 1 if counts["FAIL"] or counts["FIXED"] else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Quick checks of a finished Proteus program.")
    parser.add_argument("program", help="the program file, for example build/proteus.com")
    parser.add_argument("check", nargs="*", help="names of the checks to run (default: all)")
    args = parser.parse_args()

    names = [function.__name__ for function in CHECKS]
    for name in [*args.check, *EXPECTED_FAILURES]:
        if name not in names:
            parser.error(f"there is no check named {name}. Checks: {', '.join(names)}")
    if not os.path.isfile(args.program):
        parser.error(f"{args.program} doesn't exist")

    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace", line_buffering=True)
    faulthandler.dump_traceback_later(600, exit=True)  # in case something hangs in spite of TIMEOUT
    root = os.path.realpath(tempfile.mkdtemp(prefix="proteus-smoke-"))
    started = time.monotonic()
    print(f"Checking {args.program} on {SYSTEM}...")
    try:
        program = os.path.abspath(args.program)
        selected = [f for f in CHECKS if not args.check or f.__name__ in args.check]
        code = run_checks(selected, lambda name: Sandbox(program, root, name))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"({time.monotonic() - started:.1f} s)")
    return code


if __name__ == "__main__":
    sys.exit(main())
