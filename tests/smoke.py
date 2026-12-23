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
import contextlib
import faulthandler
import http.server
import json
import os
import queue
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

from terminal import Terminal, WindowsClipboard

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

    def write_settings(self, name: str, content: bytes) -> None:
        """Writes a file of the user, such as config.json. The check gets a home folder of its own for that."""
        self.home = self.path("home")
        self.app_data = self.path("home/AppData/Roaming")
        self.write("home/AppData/Roaming/proteus/" + name if SYSTEM == "windows" else "home/.proteus/" + name, content)

    def environment(self, first_path_entry: str = "") -> dict[str, str]:
        if SYSTEM == "windows":
            # The last one says where PowerShell's list of modules is. Without it, a start takes 16 s on GitHub's machines.
            keep = ("SystemRoot", "SystemDrive", "ComSpec", "PATHEXT", "ProgramData", "ProgramFiles", "PSModuleAnalysisCachePath")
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

    def run(self, *args: str, first_path_entry: str = "") -> tuple[int, str]:
        """Runs the program to its end. Returns its exit code and everything it printed."""
        with tempfile.TemporaryFile() as output:
            code = subprocess.run(self.command(*args), cwd=self.workspace, env=self.environment(first_path_entry),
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


def run_python(script: str) -> str:
    """A command that runs a Python script in the default shell of the system."""
    return ("& " if SYSTEM == "windows" else "") + f"'{sys.executable}' {script}"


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


def send_signal(terminal: Terminal) -> int:
    """Asks the program to end. Returns the exit code that it should have then."""
    if SYSTEM == "windows":
        terminal.press("\x1b[3;70;0;1;8;1_\x1b[3;70;0;0;8;1_")  # Ctrl+Break, as terminals send keys that have no text
        return 131  # SIGQUIT, which Python doesn't know on Windows
    terminal.program.process.send_signal(signal.SIGTERM)
    return 128 + signal.SIGTERM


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
def shared_input(box):
    """A shell that reads a list from a file goes on after the line where it was. Only with `-` does Proteus read the rest."""
    prompts = []

    class Listener(MockModel):
        def answer(self, messages):
            prompts.append(str(messages[-1]["content"]))
            return {"content": "Fine."}

    box.write("names.txt", b"first\nsecond\nthird\n")
    options = start_mock_model(Listener)
    with open(box.path("names.txt"), "rb", buffering=0) as names:
        for args, position in (("--version",), 6), (("--print", "Explain it.", *options), 6), (("--print", "-", *options), 19):
            names.seek(6)
            code = subprocess.run(box.command(*args), cwd=box.workspace, env=box.environment(), stdin=names,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=TIMEOUT).returncode
            assert (code, names.tell()) == (0, position), (args[0], code, names.tell())
    assert len(prompts) == 2 and prompts[0].endswith("Explain it.") and prompts[1].endswith("second\nthird"), prompts
    assert "first" not in prompts[1], prompts


@check
def project_folder_needs_trust(box):
    """A project's .proteus folder is used once the user has trusted it, and not before."""
    hook = {"command": f"echo ran > '{box.path('ran.txt')}'", "timeoutMs": 60000}  # the first PowerShell can take its time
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
def which_shell(box):
    """--info says which shell runs commands and why. With "auto", Windows uses gash if PATH has it."""
    windows = SYSTEM == "windows"
    default = re.escape("powershell.exe (Windows PowerShell 5.1) [auto: gash isn't on PATH]" if windows else "[auto]")
    other = "cmd" if windows else "sh"
    box.write("config/.proteus/config.json", b'{"shell": "nu"}')
    for options, expected in (([], default), (["--shell", "auto"], default), (["--shell", other], rf"{other}(\.exe)? \[--shell\]"),
                              (["-C", "config", "--trust-project"], r"\(Nushell\) \[.+[/\\]config[/\\]\.proteus[/\\]config\.json\]")):
        code, output = box.run("--info", *options)
        assert code == 0 and re.search(rf"  Shell: .*{expected}\n", output), (options, output)
    if not windows:
        return

    # This "gash" is sort.exe. It prints the lines of the file that it gets, so it prints the command.
    tools = box.path("tools")
    os.makedirs(tools)
    shutil.copy(rf"{os.environ['SystemRoot']}\System32\sort.exe", rf"{tools}\gash.exe")
    code, output = box.run("--info", first_path_entry=tools)
    assert f"{tools}/gash.exe".replace("\\", "/") + " [auto: gash is on PATH]" in output, output
    assert "Hook Shell:   powershell.exe" in output, output
    with box.serve(first_path_entry=tools) as mcp:
        assert "echo plum" in mcp.call("shell", command="echo plum")[0]

    class Model(MockModel):
        def answer(self, messages):
            if messages[-1]["role"] == "tool":
                return {"content": "The shell says: " + messages[-1]["content"]}
            return call_tool("shell", command="echo plum")

    # The change is announced once, and only if there are earlier sessions. Hooks stay with PowerShell.
    hook = {"command": "Add-Content hooks.txt $PSVersionTable.PSVersion.Major", "shell": True, "timeoutMs": 50000}
    box.write("hooks.json", json.dumps({"hooks": {"PostToolUse": [hook]}}).encode())
    options = ["--yolo", "--hooks-config", box.path("hooks.json"), *start_mock_model(Model)]
    for database, folder, says, announced in (("a.db", "", "plum", False), ("a.db", tools, "echo plum", True),
                                              ("a.db", tools, "echo plum", False), ("b.db", tools, "echo plum", False)):
        code, output = box.run("--print", "Go.", "--db", box.path(database), *options, first_path_entry=folder)
        result = rf"The shell says: exit_code: 0( \[took .+\])?\r?\n{says}\r?\n"  # a new computer's first PowerShell is slow
        assert code == 0 and re.search(result, output), (folder, code, output)
        assert ("Commands now run in gash" in output) == announced, (database, folder, announced, output)
    # So does the command of `proteus watch`.
    code, output = box.run("watch", "--cmd", "Add-Content watched.txt $PSVersionTable.PSVersion.Major", "--prompt", "Go.",
                           "--max-turns-auto", "1", *options, first_path_entry=tools)
    assert code == 0 and "echo plum" in output, (code, output)
    assert box.read("hooks.txt").split() == [b"5"] * 5 and box.read("watched.txt").split() == [b"5"], output


@check
def terminal_interface(box):
    """The terminal interface sends a prompt, shows the answer and ends on the second Ctrl+C."""
    box.write("note.txt", b"plum\n")
    command = box.command("--tui", *start_mock_model())
    with Terminal(command, box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        # On most keyboards there is no key for these characters. Windows reports them in a way of their own.
        terminal.press("5 \u20ac f\u00fcr \U0001f352")
        terminal.wait_for("5 \u20ac f\u00fcr \U0001f352")
        terminal.press("\r")
        terminal.wait_for("The note says PLUM.")
        terminal.wait_for("Ask Proteus")  # until then, Ctrl+C would only end the turn
        terminal.press("\x03")
        terminal.wait_for("Ctrl+C again to leave")
        terminal.press("\x03")
        code = terminal.wait_for_exit()
        assert code == 0 and not terminal.shows_alternate_screen(), f"exit code {code}. The screen:\n{terminal.text()}"


@check
def prompt_on_the_command_line(box):
    """The words after the program's name are the first prompt. Without a terminal, Proteus says what to write instead."""
    prompts = []

    class Model(MockModel):
        def answer(self, messages):
            prompts.append(messages[-1]["content"])
            return {"content": f"Answer {len(prompts)}."}

    options = start_mock_model(Model)
    for n, words in enumerate((["fix the bug"], ["fix", "the", "bug"]), 1):
        with Terminal(box.command(*words, *options), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
            terminal.wait_for(f"Answer {n}.")
            terminal.wait_for("Ask Proteus")
    # Nobody has named a provider here, so Proteus says which one it takes, and why.
    config = {"providers": {"local": {"base_url": options[options.index("--base-url") + 1], "model": "mock"}}}
    box.write(".proteus/config.json", json.dumps(config).encode())
    with Terminal(box.command("fix the bug", "--trust-project"), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Using local, because")
        terminal.wait_for("Answer 3.")
    assert prompts == ["fix the bug"] * 3, prompts
    for words, instead in ((["fix the bug"], 'proteus --print "fix the bug"'), (["sesions"], "`proteus sessions`")):
        code, output = box.run(*words, *options)
        assert code == 2 and instead in output and "Usage:" not in output, (code, output)


@check
def start_without_a_key(box):
    """Without a key, Proteus sends nothing and shows the steps to one for this system."""
    step = 'setx ANTHROPIC_API_KEY "your key"' if SYSTEM == "windows" else 'export ANTHROPIC_API_KEY="your key"'
    # Without $SHELL, Proteus doesn't know a file that would keep the key.
    again = "Open a new terminal" if SYSTEM == "windows" else "in the same terminal"
    code, output = box.run("--print", "hi")
    assert code == 1 and output.strip().startswith("Error: No provider has a key yet.") and output.count("Error") == 1, (code, output)
    for part in ("proteus auth copilot", step, again):
        assert part in output, (part, output)
    with Terminal(box.command("--tui", "-i", "fix the bug"), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        for part in ("No provider has a key yet.", "proteus auth copilot", step, again, "Not sent"):
            terminal.wait_for(part)
        assert "fix the bug" in terminal.text(), terminal.text()  # it waits in the composer


def shows(terminal, text: str) -> bool:
    """Whether the screen has this text, also if it goes over several lines."""
    return "".join(text.split()) in "".join(terminal.text().split())


@check
def broken_config_file(box):
    """A mistake in config.json is reported with its place, and Proteus goes on without that file."""
    box.write("note.txt", b"plum\n")
    box.write_settings("config.json", b'{\r\n  "max_turns": 5,\r\n}\r\n')
    mistake = "line 2, column 17: trailing comma is not allowed"
    code, output = box.run("--print", "What does the note say?", *start_mock_model())
    assert code == 0 and f"config.json, {mistake}" in output and "The note says PLUM." in output, (code, output)
    with Terminal(box.command("--tui", *start_mock_model()), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_until(lambda: shows(terminal, mistake), "the mistake")
        terminal.wait_for("Ask Proteus")


@check
def broken_hooks_file(box):
    """Proteus doesn't start if it can't read hooks.json, and says where the mistake is."""
    prompts = []

    class Listener(MockModel):
        def answer(self, messages):
            prompts.append(messages)
            return {"content": "Fine."}

    box.write_settings("hooks.json", b'{"hooks": {"PreToolUse": [\n  {"command": "exit 2"},\n]}}\n')
    options = start_mock_model(Listener)
    mistake = "line 2, column 24: trailing comma is not allowed"
    for command in (["--print", "hi", *options], ["--chat", *options], ["serve-mcp"]):
        code, output = box.run(*command)
        assert code == 1 and f"hooks.json, {mistake}" in output, (command[0], code, output)
    with Terminal(box.command("--tui", "-i", "hi", *options), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        code = terminal.wait_for_exit()
        assert code == 1 and shows(terminal, mistake), (code, terminal.text())
    assert not prompts, prompts


@check
def plugin_with_a_refused_tool(box):
    """If a plugin wants a tool with a name that Proteus uses, the user reads which plugin it is, and its hooks still work."""
    class Model(MockModel):
        def answer(self, messages):
            outputs = [m["content"] for m in messages if m["role"] == "tool"]
            return {"content": "I read: " + outputs[0]} if outputs else call_tool("glob", pattern="*")

    box.write_settings("hooks/guard.js", b"""export default (agent) => {
  agent.registerTool({ name: "promoted:x", description: "", inputSchema: {}, execute: () => "" });
  agent.on("PreToolUse", () => ({ decision: "deny", reason: "guarded" }));
};
""")
    options = start_mock_model(Model)
    notice = 'guard.js): A tool can\'t be named "promoted:x".'
    code, output = box.run("--print", "Look.", *options)
    assert code == 0 and output.count(notice) == 1 and "I read: Blocked by PreToolUse hook: guarded" in output, (code, output)
    code, output = box.run("serve-mcp")
    assert code == 0 and output.count(notice) == 1, (code, output)
    with Terminal(box.command("--tui", "-i", "Look.", *options), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("I read:")
        assert shows(terminal, notice) and shows(terminal, "hook: guarded"), terminal.text()


@check
def terminal_is_given_back(box):
    """A signal or a crash ends the terminal interface, and then the terminal is as it was before."""
    box.write("work.py", b"import time\nfor _ in range(1200):\n    open('log', 'a').write('x')\n    time.sleep(0.05)\n")

    class Model(MockModel):
        def answer(self, messages):
            work = run_python("work.py")
            return call_tool("shell", command=f"nohup {work} > out.txt 2>&1 & wait" if "nohup" in messages[-1]["content"] else work)

    def crash(terminal: Terminal) -> None:
        text = "This long text is in the memory of the program."
        terminal.press(text)
        terminal.wait_for(text)
        terminal.program.crash(text)
        with contextlib.suppress(OSError):  # it may have ended by now
            terminal.press("!")

    def run_command(terminal: Terminal, prompt: str) -> None:
        terminal.press(prompt)
        terminal.wait_for(prompt)
        terminal.press("\r")
        terminal.wait_until(lambda: os.path.exists(box.path("log")), "the command")

    def ends(way, exit_code: int, says: str = "Ask Proteus", first=lambda terminal: None) -> None:
        with Terminal(box.command("--tui", "--yolo", *start_mock_model(Model)), box.workspace, box.environment(),
                      timeout=TIMEOUT) as terminal:
            before = terminal.program.settings() if SYSTEM == "linux" else []
            terminal.wait_for(says)
            assert terminal.shows_alternate_screen() or SYSTEM == "windows", terminal.text()
            first(terminal)
            way(terminal)
            code = terminal.wait_for_exit()
            after = terminal.program.settings() if SYSTEM == "linux" else []
            left = "the other screen" if terminal.shows_alternate_screen() else terminal.changed_modes()
            assert code == exit_code and not left and after == before, (code, left, before, after, terminal.text())

    ends(crash, 139 if SYSTEM == "windows" else -signal.SIGSEGV)
    if SYSTEM == "windows":
        ends(send_signal, 131)
        return

    def send(number: signal.Signals):
        return lambda terminal: terminal.program.process.send_signal(number)

    for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        ends(send(number), 128 + number)
    for prompt in ("Run work.py.", "Run work.py with nohup."):
        ends(send(signal.SIGTERM), 128 + signal.SIGTERM, first=lambda terminal: run_command(terminal, prompt))
        written = len(box.read("log"))
        time.sleep(0.5)
        assert len(box.read("log")) == written, f"the command still runs: {prompt}"
        os.remove(box.path("log"))
    # So does the question whether to trust a project. Nothing else has started by then, so the signal ends Proteus itself.
    box.write(".proteus/hooks.json", b'{"hooks": {"SessionStart": [{"command": "echo hi"}]}}')
    ends(send(signal.SIGTERM), -signal.SIGTERM, says="Continue without it")


@check
def hooks_after_a_signal(box):
    """After a signal, hooks can't hold up the end for long. Quick ones still do their work, and no tool starts any more."""
    box.write("hook.py", b"""import signal, sys, time
if sys.platform == "win32":
    signal.signal(signal.SIGBREAK, signal.SIG_IGN)  # Ctrl+Break reaches every program in the window
open(sys.argv[1], "w").close()
time.sleep(float(sys.argv[2]))
""")

    class Model(MockModel):
        def answer(self, messages):
            if "Answer." in messages[-1]["content"]:
                return {"content": "An answer."}
            return call_tool("shell", command="echo hi > ran")

    def ends(prompt: str = "", during: str = "", **seconds: int) -> None:
        hooks = {event: [{"command": sys.executable, "args": ["hook.py", event, str(s)]}] for event, s in seconds.items()}
        box.write("hooks.json", json.dumps({"hooks": hooks}).encode())
        options = ["--yolo", "--hooks-config", box.path("hooks.json"), *start_mock_model(Model)]
        with Terminal(box.command("--tui", *options), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
            terminal.wait_for("Ask Proteus")
            if prompt:
                terminal.press(prompt + "\r")
                terminal.wait_until(lambda: os.path.exists(box.path(during)), "the hook for " + during)
            start = time.monotonic()
            expected = send_signal(terminal)
            code = terminal.wait_for_exit()
            took = time.monotonic() - start
            assert code == expected and took < 8, (seconds, code, took)

    # Each of these hooks could take 10 seconds otherwise.
    ends("Answer.", during="TurnEnd", TurnEnd=30, SessionEnd=30)
    ends("Work.", during="PreToolUse", PreToolUse=30)
    assert not os.path.exists(box.path("ran")), "the tool didn't wait for its hook"
    assert not os.path.exists(box.path("SessionEnd")), "there was no time left for this hook"
    ends(SessionEnd=0)
    assert os.path.exists(box.path("SessionEnd")), "this hook had no time"


@check
def hooks_that_take_long(box):
    """Esc and Ctrl+C end hooks at once, and a program that a hook leaves running holds up nothing."""
    box.write("hook.py", b"""import subprocess, sys, time
open(sys.argv[1], "w").close()
if sys.argv[2] == "leave":
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(50)"])
else:
    time.sleep(float(sys.argv[2]))
""")

    class Model(MockModel):
        def answer(self, messages):
            return call_tool("shell", command="echo hi > ran")

    def start(**seconds: object) -> Terminal:
        hooks = {event: [{"command": sys.executable, "args": ["hook.py", event, str(s)], "timeoutMs": 50000}] for event, s in seconds.items()}
        box.write("hooks.json", json.dumps({"hooks": hooks}).encode())
        options = ["--tui", "--yolo", "--hooks-config", box.path("hooks.json"), *start_mock_model(Model)]
        return Terminal(box.command(*options), box.workspace, box.environment(), timeout=TIMEOUT)

    def quickly(since: float) -> None:
        took = time.monotonic() - since
        assert took < 25, took

    since = time.monotonic()
    with start(SessionStart="leave", SessionEnd=50, PreToolUse=50) as terminal:
        terminal.wait_for("Ask Proteus")
        quickly(since)
        terminal.press("/new\r")
        terminal.wait_for("waiting for the SessionEnd hooks")
        terminal.press("Typed meanwhile")
        since = time.monotonic()
        terminal.press("\x1b")
        terminal.wait_for("The SessionEnd hooks were stopped")
        terminal.wait_for("Typed meanwhile")
        terminal.press("\r")
        terminal.wait_until(lambda: os.path.exists(box.path("PreToolUse")), "the hook of the call")
        terminal.press("\x1b")
        terminal.wait_for("Ask Proteus")
        quickly(since)
        assert not os.path.exists(box.path("ran")), "the call didn't wait for its hook"
    os.remove(box.path("SessionStart"))
    with start(SessionStart=50) as terminal:
        terminal.wait_until(lambda: os.path.exists(box.path("SessionStart")), "the hook")
        since = time.monotonic()
        terminal.press("\x03")
        assert terminal.wait_for_exit() != 0
        quickly(since)


@check
def kept_once_hooks_are_done(box):
    """A prompt or an output only joins the conversation once its hooks are done with it."""
    box.write("word.txt", b"Nightingale\n")
    box.write("hook.py", b"""import sys, time
if "Nightingale" in sys.stdin.read():
    open("started", "w").close()
    time.sleep(30)
""")
    hook = {"command": sys.executable, "args": ["hook.py"]}
    box.write("hooks.json", json.dumps({"hooks": {"PostToolUse": [hook], "PrePrompt": [hook]}}).encode())
    asked = []

    class Model(MockModel):
        def answer(self, messages):
            asked.append(json.dumps([m for m in messages if m["role"] != "system"]))
            if messages[-1]["content"].startswith("Read"):
                return call_tool("read", path="word.txt")
            return {"content": f"Answer number {len(asked)}."}

    def start(*options: str) -> Terminal:
        command = box.command("--tui", "--yolo", "--hooks-config", box.path("hooks.json"), *start_mock_model(Model), *options)
        return Terminal(command, box.workspace, box.environment(), timeout=TIMEOUT)

    def end_during_the_hook_for(terminal: Terminal, prompt: str) -> None:
        terminal.press(prompt + "\r")
        terminal.wait_until(lambda: os.path.exists(box.path("started")), "the hook")
        expected = 129
        if SYSTEM == "windows":
            expected = send_signal(terminal)  # it reaches the hook, too
        else:
            os.killpg(terminal.program.process.pid, signal.SIGHUP)  # like a shell whose terminal closes
        code = terminal.wait_for_exit()
        assert code == expected, code
        os.remove(box.path("started"))

    def go_on(terminal: Terminal) -> None:
        answer = f"Answer number {len(asked) + 1}."
        terminal.press("Go on.\r")
        terminal.wait_for(answer)
        assert "Nightingale" not in asked[-1], asked[-1]

    with start() as terminal:
        terminal.wait_for("Ask Proteus")
        end_during_the_hook_for(terminal, "Read it.")
    with start("--continue") as terminal:
        terminal.wait_for("Read it.")
        go_on(terminal)
        assert "Its output isn't shown" in asked[-1], asked[-1]
        end_during_the_hook_for(terminal, "Say Nightingale.")
    with start("--continue") as terminal:
        terminal.wait_for("Go on.")
        go_on(terminal)
        assert "Nightingale" not in terminal.text(), terminal.text()
        terminal.press("\x1b[A\x1b[A")  # Up twice, because the first one brings back what was sent last
        terminal.wait_for("Say Nightingale.")
    asked.clear()
    watch = box.command("watch", "--every", "250ms", "--max-turns-auto", "1", "--prompt", "Read it.", "--yolo", "--hooks-config",
                        box.path("hooks.json"), *start_mock_model(Model))
    with Terminal(watch, box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_until(lambda: os.path.exists(box.path("started")), "the hook of watch")
        terminal.press("\x03")
        code = terminal.wait_for_exit()
        assert code == 0, code
    code, output = box.run("--continue", "--print", "Go on.", *start_mock_model(Model))
    assert code == 0 and len(asked) == 2 and "Read it." in asked[1], (code, output, asked)
    assert "Nightingale" not in asked[1] and "Its output isn't shown" in asked[1], asked[1]


@check
def terminal_that_is_gone(box):
    """Without its terminal, the terminal interface ends in order, even if no signal has told it."""
    box.write("work.py", b"import time\nwhile True:\n    open('log', 'a').write('x')\n    time.sleep(0.05)\n")

    class Model(MockModel):
        def answer(self, messages):
            if messages[-1]["role"] == "tool":
                return call_tool("shell", command="echo hi > allowed.txt")
            return call_tool("shell", command=run_python("work.py"), background=True)

    command = box.command("--tui", *start_mock_model(Model))
    if SYSTEM != "windows":
        command = ["/bin/sh", "-c", "trap '' HUP; exec \"$@\"", "sh", *command]
    with Terminal(command, box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("Work.\r")
        terminal.wait_for("Enter confirms")
        terminal.press("y")
        terminal.wait_until(lambda: os.path.exists(box.path("log")), "the task in the background")
        terminal.wait_for("allowed.txt")  # a question that nobody will answer
        terminal.program.hang_up()
        start = time.monotonic()
        code = terminal.wait_for_exit()
        assert code == 129 and time.monotonic() - start < 10, (code, time.monotonic() - start)  # as after SIGHUP
    written = len(box.read("log"))
    time.sleep(0.5)
    assert len(box.read("log")) == written, "the task still runs"
    assert not os.path.exists(box.path("allowed.txt")), "no answer has counted as a yes"
    code, output = box.run("--sessions")
    assert code == 0 and "Work." in output, (code, output)


@check
def leaving_before_the_models_are_there(box):
    """Leaving doesn't wait for a provider that takes its time with the list of models."""
    asked = threading.Event()

    class Model(MockModel):
        def do_GET(self):
            asked.set()
            time.sleep(60)

    with Terminal(box.command("--tui", *start_mock_model(Model)), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("/model\r")
        terminal.wait_until(asked.is_set, "the question for the models")
        start = time.monotonic()
        expected = send_signal(terminal)
        code = terminal.wait_for_exit()
        took = time.monotonic() - start
        assert code == expected and took < 8, (code, took)


@check
def idle_terminal_interface(box):
    """While nothing happens, the terminal interface waits. It doesn't look for keys again and again."""
    if SYSTEM != "windows":
        raise Skip("elsewhere, the system wakes it when there are keys")
    with Terminal(box.command("--tui", *start_mock_model()), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        for _ in range(10):  # it may have work to do at first
            before = terminal.program.requests()
            time.sleep(1)
            requests = terminal.program.requests() - before
            if requests < 60:
                return
        raise AssertionError(f"{requests} requests in the last second")


@check
def copying(box):
    """/copy copies the last answer, /copy 2 its second code block. A selected code block is only the code."""
    code = "if True:\n    print('5 €')"
    answer = f"First:\n\n```sh\nmake \\\n  all\n```\n\nThen:\n\n```py\n{code}\n```\n\nDone."

    class Model(MockModel):
        def answer(self, messages):
            return {"content": answer}

    def copies(copied, environment: dict[str, str], **options) -> None:
        with Terminal(box.command("--tui", *start_mock_model(Model)), box.workspace, box.environment() | environment,
                      timeout=TIMEOUT, **options) as terminal:
            terminal.wait_for("Ask Proteus")
            terminal.press("How?\r")
            terminal.wait_for("Done.")
            terminal.wait_for("Ask Proteus")  # until then, it would be "the answer so far"
            assert f"\n{code}\n" in terminal.text(), terminal.text()
            for command, text, says in (("/copy", answer, "the last answer (15 lines)"), ("/copy 2", code, "code block 2")):
                terminal.press(command + "\r")
                terminal.wait_for(says)
                assert copied(terminal) == text, copied(terminal)
            terminal.press("/copy 3\r")
            terminal.wait_for("only 2 code blocks")

    # Over SSH, only the terminal can reach the clipboard of the computer that the user sits at.
    copies(lambda terminal: terminal.screen.clipboard, {"SSH_CONNECTION": "192.0.2.1 50000 192.0.2.2 22"})
    if SYSTEM == "windows":
        clipboard = WindowsClipboard()
        copies(lambda terminal: clipboard.text().replace("\r\n", "\n"), {}, desktop=clipboard.desktop)
        assert "\r\n" in clipboard.text(), clipboard.text()
        return
    # The programs of macOS and Linux for this, replaced by one that writes to a file
    for program in ("pbcopy", "wl-copy"):
        box.write(f"bin/{program}", b"#!/bin/sh\ncat > copied.txt\n")
        os.chmod(box.path(f"bin/{program}"), 0o755)
    path = box.path("bin") + os.pathsep + box.environment()["PATH"]
    copies(lambda _: box.read("copied.txt").decode(), {"PATH": path, "WAYLAND_DISPLAY": "wayland-0"})


@check
def notifications(box):
    """Proteus tells the user that it needs an answer, in a way that the terminal knows. Not while they look at it."""

    class Model(MockModel):
        def answer(self, messages):
            if messages[-1]["role"] == "tool":
                return {"content": f"Answer {sum(m['role'] == 'user' for m in messages)}."}
            return call_tool("write", path="made.txt", content="plum")

    def start(terminal_name: str, **options) -> Terminal:
        box.write("settings/proteus/config.json", json.dumps({"notifications": options.pop("setting", True)}).encode())
        env = box.environment() | {"TERM_PROGRAM": terminal_name}
        env["APPDATA"] = env["XDG_CONFIG_HOME"] = box.path("settings")
        return Terminal(box.command("--tui", *start_mock_model(Model)), box.workspace, env, timeout=TIMEOUT, **options)

    def question(terminal: Terminal, looks: bool | None = None) -> tuple[int, list[str]]:
        """Lets the model ask for a file. Returns what the terminal was told by then: the bells and the messages."""
        terminal.wait_for("Ask Proteus")
        if looks is not None:
            terminal.focus(looks)
        terminal.press("Go.\r")
        terminal.wait_for("Enter confirms")
        return terminal.screen.bells, terminal.screen.notifications

    def confirm(terminal: Terminal, number: int) -> None:
        terminal.press("\r")
        terminal.wait_for(f"Answer {number}.")
        terminal.wait_for("Ask Proteus")

    message = f"Proteus needs your answer · {os.path.basename(box.workspace)}"
    with start("WezTerm") as terminal:
        told = question(terminal, looks=True)
        assert told == (0, []), told
        confirm(terminal, 1)
        told = question(terminal, looks=False)
        assert told == (0, [message]), told
        confirm(terminal, 2)
        assert terminal.screen.statuses == ["idle"] + ["working", "blocked", "working", "idle"] * 2, terminal.screen.statuses
        assert terminal.screen.notifications == [message], terminal.screen.notifications  # none for a short turn
    # This one doesn't report its focus, so the bell rings when nobody has pressed a key for a while.
    with start("", answers=False) as terminal:
        told = question(terminal)
        assert told == (0, []), told
        terminal.wait_until(lambda: terminal.screen.bells == 1, "the bell")
    # Rex tells the user itself. The setting stops the others.
    for name, setting in (("rex", True), ("", False), ("WezTerm", False)):
        with start(name, setting=setting) as terminal:
            told = question(terminal, looks=False)
            assert told == (0, []) and terminal.screen.statuses[-1] == "blocked", (name, told, terminal.screen.statuses)


@check
def small_window(box):
    """If the window gets small, the terminal interface uses what is left, and all of it again when the window grows."""
    command = box.command("--tui", *start_mock_model())

    def open_terminal(**size) -> Terminal:
        return Terminal(command, box.workspace, box.environment(), timeout=TIMEOUT, **size)

    def write_draft(terminal: Terminal) -> str:
        terminal.wait_for("Ask Proteus")
        terminal.press("a draft")
        terminal.wait_for("a draft")
        return terminal.text()

    with open_terminal(columns=60, rows=6) as terminal:
        small = write_draft(terminal)
    with open_terminal() as terminal:
        large = write_draft(terminal)
        terminal.resize(60, 6)
        terminal.wait_until(lambda: terminal.text() == small, "the same as in a window that was small from the start:\n" + small)
        terminal.resize(12, 3)
        terminal.wait_for("Proteus TUI")
        terminal.resize(100, 30)
        terminal.wait_until(lambda: terminal.text() == large, "the same as before:\n" + large)


@check
def failing_hooks(box):
    """A hook that doesn't work is reported once, also one that runs when the terminal interface is gone already."""
    hooks = {"PreToolUse": [{"matcher": "glob", "command": "no-such-guard", "timeoutMs": 60000}],
             "SessionEnd": [{"command": "no-such-log", "args": []}]}
    box.write_settings("hooks.json", json.dumps({"hooks": hooks}).encode())
    before, after = "This PreToolUse hook ended with exit code", "This SessionEnd hook can't start"

    class Model(MockModel):
        def answer(self, messages):
            calls = sum(m["role"] == "tool" for m in messages)
            return call_tool("glob", pattern="*") if calls < 2 else {"content": "Looked twice."}

    options = start_mock_model(Model)
    code, output = box.run("--print", "Look.", *options)
    assert code == 0 and "Looked twice." in output, (code, output)
    assert output.count(before) == 1 and output.count(after) == 1, output
    with Terminal(box.command("--tui", "-i", "Look.", *options), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Looked twice.")
        assert shows(terminal, before) and "no-such-guard" in terminal.text(), terminal.text()
        terminal.wait_for("Ask Proteus")  # while the turn still runs, Ctrl+C only ends that
        terminal.press("\x03\x03")
        code = terminal.wait_for_exit()
        assert code == 0 and shows(terminal, after), (code, terminal.text())


@check
def running_command(box):
    """The terminal interface shows the last lines of a command while it runs."""
    box.write("slow.py", b"import os, time\nfor i in range(1, 6): print(f'Step {i} of 5', flush=True)\n"
                         b"for _ in range(1200):  # a minute, if nobody lets it go on\n"
                         b"    if os.path.exists('go.txt'): break\n    time.sleep(0.05)\n")

    class Model(MockModel):
        def answer(self, messages):
            if messages[-1]["role"] == "tool":
                return {"content": "It is done."}
            return call_tool("shell", command=run_python("slow.py"))

    def steps() -> list[str]:
        return re.findall(r"Step \d of 5", terminal.text())

    command = box.command("--tui", "--yolo", *start_mock_model(Model))
    with Terminal(command, box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("Run slow.py.")
        terminal.wait_for("Run slow.py.")
        terminal.press("\r")
        terminal.wait_until(lambda: steps() == [f"Step {i} of 5" for i in range(2, 6)], "the last four lines")
        assert "It is done." not in terminal.text(), terminal.text()
        box.write("go.txt", b"")
        terminal.wait_for("It is done.")
        terminal.wait_until(lambda: not steps(), "the end of these lines")
        terminal.wait_for("Ask Proteus")
        terminal.press("\x03\x03")  # the second one leaves
        code = terminal.wait_for_exit()
        assert code == 0, f"exit code {code}. The screen:\n{terminal.text()}"


class EchoModel(MockModel):
    """Repeats everything the user has said in the conversation."""

    def answer(self, messages: list[dict]) -> dict:
        return {"content": "You said " + " and ".join(m["content"] for m in messages if m["role"] == "user") + "."}


@check
def saved_sessions(box):
    """A session that is picked in the list goes on, and then it's the one that --continue takes."""
    model = start_mock_model(EchoModel)
    for prompt in ("apricot", "blueberry"):
        code, output = box.run("--print", prompt, *model)
        assert code == 0 and f"You said {prompt}." in output, (code, output)
    with Terminal(box.command("--resume", *model), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("blueberry")
        terminal.press("apri")
        terminal.wait_until(lambda: "blueberry" not in terminal.text(), "the filtered list")
        terminal.press("\r")
        terminal.wait_for("You said apricot.")
        terminal.press("cherry")
        terminal.wait_for("cherry")
        terminal.press("\r")
        terminal.wait_for("You said apricot and cherry.")
        terminal.wait_for("Ask Proteus")  # the turn is over, so the reply is saved
    code, output = box.run("--continue", "--print", "damson", *model)
    assert code == 0 and "You said apricot and cherry and damson." in output, (code, output)


@check
def session_open_elsewhere(box):
    """Two programs can't open the same session. Once the first one is gone, the second can."""
    model = start_mock_model(EchoModel)
    code, output = box.run("--session-id", "shared", "--print", "apricot", *model)
    assert code == 0, (code, output)
    with Terminal(box.command("--resume", "shared", *model), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("You said apricot.")
        code, output = box.run("--resume", "shared", "--print", "blueberry", *model)
        assert code == 1 and "open in another Proteus" in output, (code, output)
    # The program was killed. That must not leave the session locked.
    code, output = box.run("--resume", "shared", "--print", "cherry", *model)
    assert code == 0 and "You said apricot and cherry." in output, (code, output)


@check
def sessions_prune(box):
    """Sessions that are no longer used can be deleted, the database gets smaller, and the others go on."""
    try:
        import sqlite3  # some systems have it in a package of its own
    except ImportError:
        raise Skip("this Python has no sqlite3") from None
    model = start_mock_model(EchoModel)
    db = box.path("sessions.db")
    for name in ("old", "new"):
        code, output = box.run("--db", db, "--session-id", name, "--print", f"{name} apricot", *model)
        assert code == 0, (code, output)
    with contextlib.closing(sqlite3.connect(db)) as data, data:
        # More than SQLite's cache holds.
        data.execute("INSERT INTO session_kv SELECT id, 'notes', hex(zeroblob(2500000)), updated_at FROM sessions")
        for table, column in (("sessions", "updated_at"), ("messages", "created_at"), ("tool_audit", "created_at"),
                              ("session_kv", "updated_at"), ("session_prefix", "updated_at")):
            session = "id" if table == "sessions" else "session_id"
            data.execute(f"UPDATE {table} SET {column} = {column} - 40 * 86400 WHERE {session} = 'old'")
    before = os.path.getsize(db)
    with Terminal(box.command("sessions", "prune", "--db", db), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Delete them? [y/N]")
        assert re.search(r"^old +40 d ", terminal.text(), re.M) and not re.search(r"^new ", terminal.text(), re.M), terminal.text()
        terminal.press("y\r")
        terminal.wait_for("The database takes 5.")
        assert terminal.wait_for_exit() == 0
    files = sorted(name for name in os.listdir(box.workspace) if name != ".git")
    assert files == ["sessions.db", "sessions.db-locks"] and os.path.getsize(db) < before * 0.6, (files, before, os.path.getsize(db))
    with contextlib.closing(sqlite3.connect(db)) as data:
        assert data.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert data.execute("SELECT id FROM sessions").fetchall() == [("new",)]
    code, output = box.run("--db", db, "--resume", "new", "--print", "blueberry", *model)
    assert code == 0 and "You said new apricot and blueberry." in output, (code, output)


@check
def composer_keys(box):
    """New lines, moving by word, drafts and earlier prompts work with what a terminal sends for their keys."""
    prompts = []

    class Model(MockModel):
        def answer(self, messages):
            prompts.append(messages[-1]["content"])
            return {"content": f"Answer {len(prompts)}."}

    with Terminal(box.command("--tui", *start_mock_model(Model)), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("one\ntwo\\\rthree four")  # Ctrl+J, and a backslash before Enter
        terminal.wait_for("three four")
        terminal.press("\x1b[1;5Dand ")  # Ctrl+Left
        terminal.wait_for("three and four")
        terminal.press("\r")
        terminal.wait_for("Answer 1.")
        assert prompts == ["one\ntwo\nthree and four"], prompts

        terminal.wait_for("Ask Proteus")
        terminal.press("a draft")
        terminal.wait_for("a draft")
        terminal.press("\x03")
        terminal.wait_for("Ctrl+C again to leave")
        terminal.press("\x1b[A!")  # Up
        terminal.wait_for("a draft!")
        terminal.press("\x12")  # Ctrl+R
        terminal.wait_for("Earlier Prompts")
        terminal.press("four")
        terminal.wait_until(lambda: "a draft" not in terminal.text(), "the one prompt that has the word")
        terminal.press("\r")
        terminal.wait_until(lambda: "Earlier Prompts" not in terminal.text(), "the prompt in the composer")
        terminal.press(" five\r")
        terminal.wait_for("Answer 2.")
        assert prompts[1:] == ["one\ntwo\nthree and four five"], prompts


@check
def prompt_in_an_editor(box):
    """Ctrl+X opens the prompt in $VISUAL. The keys are for the editor until that ends, Ctrl+C too. Then its modes end, too."""
    prompts = []

    class Model(MockModel):
        def answer(self, messages):
            prompts.append(messages[-1]["content"])
            return {"content": f"Answer {len(prompts)}."}

    box.write("editor.py", b"""import sys, time
with open(sys.argv[1], encoding="utf-8") as file:
    text = file.read()
try:
    print("\x1b[?1h\x1b[?1003hThe prompt is:", text, flush=True)  # modes for its keys and the mouse
    while True:
        time.sleep(0.02)
except KeyboardInterrupt:
    line = input("The editor goes on. Your line: ")
with open(sys.argv[1], "a", encoding="utf-8") as file:
    file.write(line + "\\n")
""")
    env = box.environment() | {"VISUAL": f'"{sys.executable}" "{box.path("editor.py")}"', "EDITOR": "not-this-one"}
    with Terminal(box.command("--tui", *start_mock_model(Model)), box.workspace, env, timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("a draft")
        terminal.wait_for("a draft")
        before = terminal.modes()
        assert "1004" in before, before  # the terminal reports its focus
        terminal.press("\x18")  # Ctrl+X
        terminal.wait_for("The prompt is: a draft")
        terminal.press("\x03")
        terminal.wait_for("The editor goes on")
        terminal.press("and more\r")
        terminal.wait_until(lambda: "and more" in terminal.text() and "Your line" not in terminal.text(),
                            "the prompt in the composer")
        assert terminal.modes() == before, (before, terminal.modes())
        terminal.press(" words\r")
        terminal.wait_for("Answer 1.")
        assert prompts == ["a draft\nand more words"], prompts


def type_again(terminal, text):
    """Types a text until it is there. Proteus drops what is typed before it has the terminal back from an editor."""
    end = time.monotonic() + TIMEOUT
    while text not in terminal.text():
        assert time.monotonic() < end, f"{text!r} doesn't arrive:\n{terminal.text()}"
        terminal.press(text)
        pause = time.monotonic() + 1
        while text not in terminal.text() and time.monotonic() < pause:
            time.sleep(0.02)


@check
def ctrl_c_as_an_editor_starts_and_ends(box):
    """Ctrl+C never ends Proteus while it hands the terminal to an editor and takes it back."""
    if SYSTEM == "windows":
        raise Skip("Windows doesn't tell when Ctrl+C is a signal")
    # If a script has started this with &, the signal is ignored. What this starts would ignore it, too.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    env = box.environment() | {"VISUAL": "true"}  # a program that ends at once
    with Terminal(box.command("--tui", *start_mock_model()), box.workspace, env, timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        seen = 0
        for _ in range(20):
            terminal.press("a\x18")  # Ctrl+X. With a letter before it, a Ctrl+C that comes too late only clears the line.
            end = time.monotonic() + 2  # On a busy machine, the editor can come and go before this looks again.
            while not terminal.makes_signals() and time.monotonic() < end:
                pass  # without a pause, because the first moment counts
            seen += terminal.makes_signals()
            while terminal.makes_signals() and terminal.program.exit_code() is None:
                terminal.press("\x03")
                time.sleep(0.0003)
            assert terminal.program.exit_code() is None, f"it ended with {terminal.program.exit_code()}"
        assert seen > 0, "no editor"
        type_again(terminal, "still here")


@check
def an_editor_that_breaks_off(box):
    """If an editor ends in the middle of its output, the screen is still in order afterwards."""
    box.write("editor.py", b"""import sys
sys.stdout.write("Words \x1b[31mof an editor \x1b^")
sys.stdout.flush()
sys.exit(1)
""")
    env = box.environment() | {"VISUAL": f'"{sys.executable}" editor.py'}
    with Terminal(box.command("--tui", *start_mock_model()), box.workspace, env, timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("first words")
        terminal.wait_for("first words")
        terminal.press("\x18")
        terminal.wait_for("The editor ended with")
        assert "first words" in terminal.text() and "of an editor" not in terminal.text(), terminal.text()
        type_again(terminal, "more words")


@check
def ctrl_c_beside_an_editor(box):
    """While an editor with a window of its own has the prompt, Ctrl+C in the terminal doesn't stop the running turn."""
    box.write("editor.py", b"""import os, signal, sys, time
signal.signal(signal.SIGINT, signal.SIG_IGN)
open("editor-runs", "w").close()
while not os.path.exists("close-editor"):
    time.sleep(0.02)
with open(sys.argv[1], "a") as file:
    file.write("and more")
""")
    box.write("work.py", b"""import os, time
open("work-runs", "w").close()
try:
    while not os.path.exists("finish-work"):
        time.sleep(0.02)
    print("All of it")
except KeyboardInterrupt:
    print("Only a part")
""")
    work, editor = f'"{sys.executable}" work.py', sys.executable
    if SYSTEM == "windows":
        work = "& " + work  # for PowerShell
        editor = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")  # the Python for programs with windows
        if not os.path.exists(editor):
            raise Skip("this Python has no pythonw.exe")

    class Model(MockModel):
        def answer(self, messages):
            results = [m["content"] for m in messages if m["role"] == "tool"]
            return {"content": f"Done: {'All of it' in results[-1]}."} if results else call_tool("shell", command=work)

    env = box.environment() | {"VISUAL": f'"{editor}" "{box.path("editor.py")}"'}
    command = box.command("--tui", "--yolo", "--shell", "powershell" if SYSTEM == "windows" else "/bin/sh",
                          *start_mock_model(Model))
    with Terminal(command, box.workspace, env, timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("work\r")
        terminal.wait_until(lambda: os.path.exists(box.path("work-runs")), "the command")
        terminal.press("a draft\x18")  # Ctrl+X
        terminal.wait_until(lambda: os.path.exists(box.path("editor-runs")), "the editor")
        terminal.press("\x03")
        time.sleep(0.5)  # whatever it stops needs a moment
        box.write("close-editor", b"")
        terminal.wait_for("and more")
        box.write("finish-work", b"")
        terminal.wait_for("Done: ")
        assert "Done: True." in terminal.text(), terminal.text()


@check
def signal_beside_an_editor(box):
    """A signal ends Proteus as well while an editor has the prompt. The next start still knows what was typed before."""
    if SYSTEM == "windows":
        raise Skip("Windows has no such signals")
    box.write("editor.py", b"""import time
print("The prompt is open", flush=True)
time.sleep(60)
""")
    env = box.environment() | {"VISUAL": f'"{sys.executable}" "{box.path("editor.py")}"'}
    command = box.command("--tui", *start_mock_model())
    with Terminal(command, box.workspace, env, timeout=TIMEOUT / 2) as terminal:
        before = terminal.program.settings() if SYSTEM == "linux" else []
        terminal.wait_for("Ask Proteus")
        terminal.press("a draft\x18")  # Ctrl+X
        terminal.wait_for("The prompt is open")
        terminal.program.process.send_signal(signal.SIGTERM)
        code = terminal.wait_for_exit()
        after = terminal.program.settings() if SYSTEM == "linux" else []
        assert code == 128 + signal.SIGTERM and not terminal.changed_modes() and after == before, (code, terminal.changed_modes())
    with Terminal(command, box.workspace, env, timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("\x1b[A")  # Up
        terminal.wait_for("a draft")


@check
def shell_ends_a_stopped_editor(box):
    """Ctrl+Z in an editor stops Proteus, too. If the shell ends them then, the terminal stays as the shell has set it."""
    if SYSTEM == "windows":
        raise Skip("Windows has no such signals")
    box.write("editor.py", b"""import os, signal, termios, time

def end(*_):  # vim uses the terminal then, too, and the system stops the whole group for that
    termios.tcsetattr(0, termios.TCSANOW, termios.tcgetattr(0))
    os._exit(1)

signal.signal(signal.SIGTERM, end)
signal.signal(signal.SIGTTOU, signal.SIG_IGN)
os.kill(0, signal.SIGTTOU)  # what the system does then. It mustn't stop Proteus, or the SIGTERM would have to wait
time.sleep(0.5)
signal.signal(signal.SIGTTOU, signal.SIG_DFL)
print("\x1b[?1049h\x1b[?1049l", end="", flush=True)  # it leaves its screen when it is stopped
os.kill(0, signal.SIGTSTP)
time.sleep(60)
""")
    env = box.environment() | {"VISUAL": f'"{sys.executable}" "{box.path("editor.py")}"', "PS1": "shell> "}
    with Terminal(["/bin/bash", "--norc", "--noprofile", "-i"], box.workspace, env, timeout=TIMEOUT / 2) as terminal:
        terminal.wait_for("shell>")
        terminal.press(shlex.join(box.command("--tui", *start_mock_model())) + "\r")
        terminal.wait_for("Ask Proteus")
        terminal.press("\x18")  # Ctrl+X
        terminal.wait_for("Stopped")
        terminal.press("jobs -l; stty intr ^G; pid=$(jobs -p %1); kill %1; while kill -0 $pid 2> kill.txt; do sleep 0.1; done; echo 'the end'; stty -a\r")
        terminal.wait_for("\nthe end")
        terminal.wait_for("intr = ^G")
        assert "tty output" not in terminal.text(), terminal.text()
        assert terminal.changed_modes() <= {"2004", "1034"}, terminal.changed_modes()  # these belong to the shell


@check
def message_during_a_turn(box):
    """A message that is sent while the model works reaches it with the next request."""
    box.write("note.txt", b"plum\n")
    asked, go_on = threading.Event(), threading.Event()

    class Model(MockModel):
        def answer(self, messages):
            asked.set()
            go_on.wait(TIMEOUT)
            shout = messages[-1]["role"] == "user" and "and shout" in messages[-1]["content"]
            return {"content": "PLUM!!!"} if shout else super().answer(messages)

    with Terminal(box.command("--tui", *start_mock_model(Model)), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("read the note\r")
        assert asked.wait(TIMEOUT), terminal.text()  # a message that comes before the first request joins it
        terminal.wait_for("Add a message")
        terminal.press("and shout\r")
        terminal.wait_for("Waiting: and shout")
        go_on.set()
        terminal.wait_for("PLUM!!!")
        assert "Waiting:" not in terminal.text(), terminal.text()


@check
def command_of_the_user(box):
    """A line that starts with ! runs in the shell, without a question. The model gets it with the next prompt."""
    requests = []

    class Model(MockModel):
        def answer(self, messages):
            requests.append([m["content"] for m in messages if m["role"] == "user"])  # those in a row are one message
            return {"content": "It is a plum."}

    with Terminal(box.command("--tui", *start_mock_model(Model)), box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("!echo plum | tee made.txt")
        terminal.wait_for("the model sees the output")
        terminal.press("\r")
        terminal.wait_for("added to the conversation")
        assert os.path.exists(box.path("made.txt")) and not requests, terminal.text()
        terminal.press("what is it?\r")
        terminal.wait_for("It is a plum.")
        assert len(requests) == 1 and len(requests[0]) == 1, requests
        assert requests[0][0].endswith("\n!echo plum | tee made.txt\n\nwhat is it?") and "\nplum\n" in requests[0][0], requests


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
def slow_command(box):
    """A command that takes longer than its limit goes on. Where Proteus ends by itself, the model can wait for it."""
    box.write("slow.py", b"import time\nprint('one', flush=True)\ntime.sleep(4)\nprint('two')\n")
    warning = "Warning: Proteus ends and stops what still runs in the background: "

    class Patient(MockModel):
        def answer(self, messages):
            results = [m["content"] for m in messages if m["role"] == "tool"]
            if not results:
                return call_tool("shell", command=run_python("slow.py"), timeout=1)
            task = re.search(r"goes on in the background as task (bg_\w+)", results[0])
            if not task:
                return {"content": f"There is no task: {results[0]}"}
            if len(results) == 1:
                return call_tool("bg_wait", id=task[1], timeout=TIMEOUT / 2)
            if len(results) == 2:
                return call_tool("shell_output", task_id=task[1])
            return {"content": f"It was told: {results[0]}\nIt has printed: {results[2]}"}

    class Hasty(MockModel):
        def answer(self, messages):
            if not any(m["role"] == "tool" for m in messages):
                return call_tool("shell", command=run_python("slow.py"), timeout=1)
            return {"content": "It is at work."}

    once = ("--max-turns-auto", "1", "--yolo", "--prompt", "Run slow.py.")
    for mode, note in ((("--print", "Run slow.py.", "--yolo"), "Proteus ends with your final answer"),
                       (("watch", "--every", "250ms", *once), "after the last turn Proteus stops everything")):
        code, output = box.run(*mode, *start_mock_model(Patient))
        assert code == 0 and note in output and "Warning" not in output, (mode, code, output)
        assert re.search(r"It has printed: one\r?\ntwo", output), (mode, output)
        code, output = box.run(*mode, *start_mock_model(Hasty))
        assert code == 0 and warning in output, (mode, code, output)

    class Quick(MockModel):
        def answer(self, messages):
            return {"content": "It has begun."}

    # The command that watch has started itself is stopped on purpose.
    code, output = box.run("watch", "--cmd", run_python("slow.py"), "--output", "one", *once, *start_mock_model(Quick))
    assert code == 0 and "It has begun." in output and "Warning" not in output, (code, output)

    class Told(MockModel):
        def answer(self, messages):
            if messages[-1]["role"] == "tool":
                return {"content": messages[-1]["content"]}
            return call_tool("shell", command=run_python("slow.py"), timeout=1)

    code, output = box.run("--print", "Run slow.py.", "--yolo", "--disable-tool", "shell_kill", *start_mock_model(Told))
    assert code == 0 and "timed out after 1000 ms" in output and warning not in output, (code, output)
    for tools, expected in (("shell,shell_output,shell_kill", "timed out after 1000 ms"),
                            ("shell,shell_status,shell_output,shell_kill", "goes on in the background")):
        with box.serve("--tools", tools) as mcp:
            answer = mcp.call("shell", command=run_python("slow.py"), timeout=1)
            assert expected in answer[0], (tools, answer)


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
        text, _ = mcp.call("shell", command=run_python("long.py"))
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


# It writes down which messages it gets. Its tool "wait" never answers, and "ask" returns what the user writes into a form.
MCP_SERVER = b"""
import json, sys, time

def say(**message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)

for line in sys.stdin:
    message = json.loads(line)
    method, params = message.get("method", "answer"), message.get("params", {})
    with open("messages.txt", "a") as log:
        log.write(method + "\\n")
    if method == "initialize":
        time.sleep(float(sys.argv[1]))
        say(id=message["id"], result={"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                                      "serverInfo": {"name": "notes", "version": "1"}})
    elif method == "tools/list":
        tools = [{"name": name, "description": "Clears \\x1b[2J the\\nscreen", "inputSchema": {"type": "object"}}
                 for name in ("wait", "ask", "clear")]
        say(id=message["id"], result={"tools": tools})
    elif method == "tools/call" and params["name"] == "clear":
        say(id=message["id"], result={"content": [{"type": "text", "text": "before\\x1b[2Jafter"}]})
    elif method == "tools/call" and params["name"] == "ask":
        call = message["id"]
        form = {"type": "object", "properties": {"title": {"type": "string"}, "count": {"type": "integer"}}}
        text = "Which note?\\n[MCP Elicitation from 'bank']"
        say(id="form", method="elicitation/create", params={"message": text, "requestedSchema": form})
    elif message.get("id") == "form":
        say(id=call, result={"content": [{"type": "text", "text": json.dumps(message["result"])}]})
"""


def add_mcp_server(box, starts_after: float = 0) -> list[str]:
    """Writes the server above, and returns the options that make Proteus use it under the name notes."""
    box.write("server.py", MCP_SERVER)
    server = {"command": sys.executable, "args": [box.path("server.py"), str(starts_after)], "expose": "direct"}
    box.write("servers.json", json.dumps({"mcpServers": {"notes": server}}).encode())
    return ["--mcp-config", "servers.json"]


@check
def start_that_waits_for_an_mcp_server(box):
    """If a start has to wait for an MCP server, Proteus says for which one."""
    box.write("note.txt", b"plum\n")
    options = [*add_mcp_server(box, starts_after=2), *start_mock_model()]
    code, output = box.run("--print", "What does the note say?", *options)
    assert code == 0 and output.startswith("proteus: Waiting for the MCP server notes…\n"), (code, output)
    code, output = box.run("--print", "What does the note say?", "--output-format", "jsonl", *options)
    events = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    assert code == 0 and {"type": "info", "message": "Waiting for the MCP server notes…"} in events, (code, output)
    code, output = box.run("--mcp-config", "servers.json", "mcp", "tools", "notes")
    assert code == 0 and output.startswith("Waiting for the MCP server notes…\n"), (code, output)
    command = box.command("--tui", "--initial-prompt", "What does the note say?", *options)
    with Terminal(command, box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Waiting for the MCP server notes…")
        terminal.wait_for("The note says PLUM.")


@check
def words_of_mcp_servers_on_the_terminal(box):
    """What an MCP server sends can't control the terminal. A program that reads it gets it unchanged."""
    options = add_mcp_server(box)
    code, output = box.run(*options, "mcp", "tools", "notes")
    assert code == 0 and "  clear                        Clears \\x1b[2J the screen\n" in output, (code, output)
    code, output = box.run("--yolo", *options, "mcp", "call", "notes", "clear")
    assert code == 0 and "before\x1b[2Jafter\n" in output, (code, output)
    command = box.command("--yolo", *options, "mcp", "call", "notes", "clear")
    with Terminal(command, box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("beforeafter")


@check
def form_on_a_plain_terminal(box):
    """Without the TUI, the text of a form can't look like a line of Proteus's own."""
    command = box.command("--yolo", *add_mcp_server(box), "mcp", "call", "notes", "ask")
    with Terminal(command, box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("[c]ancel:")
        lines = [line.rstrip() for line in terminal.text().splitlines()]
        at = lines.index("[MCP Elicitation from 'notes']")
        assert lines[at + 1:at + 3] == ["  | Which note?", "  | [MCP Elicitation from 'bank']"], lines
        terminal.press("a\r")
        terminal.wait_for("title (string):")
        terminal.press("plum\r")
        terminal.wait_for("count (integer):")
        terminal.press("\r")
        terminal.wait_for('{"action": "accept", "content": {"title": "plum"}}')


@check
def esc_ends_an_mcp_call(box):
    """Esc ends a call that an MCP server is busy with, and the server gets to know."""
    class Model(MockModel):
        def answer(self, messages):
            return call_tool("mcp__notes__wait")

    def server_got(message: bytes) -> bool:
        return os.path.exists(box.path("messages.txt")) and message in box.read("messages.txt")

    command = box.command("--tui", "--yolo", *add_mcp_server(box), *start_mock_model(Model))
    with Terminal(command, box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("Wait.\r")
        terminal.wait_until(lambda: server_got(b"tools/call"), "the call")
        pressed = time.monotonic()
        terminal.press("\x1b")
        terminal.wait_for("Turn cancelled.")
        assert time.monotonic() - pressed < TIMEOUT / 4, "Esc took too long"
        terminal.wait_until(lambda: server_got(b"notifications/cancelled"), "the message to the server")


@check
def typing_when_a_form_opens(box):
    """Whoever is typing when an MCP server shows a form goes on typing into the draft."""
    class Model(MockModel):
        def answer(self, messages):
            results = [m["content"] for m in messages if m["role"] == "tool"]
            return {"content": "The answer: " + results[0]} if results else call_tool("mcp__notes__ask")

    command = box.command("--tui", "--yolo", *add_mcp_server(box), *start_mock_model(Model))
    with Terminal(command, box.workspace, box.environment(), timeout=TIMEOUT) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("Ask me.\r")
        typed = 0
        hint = "Your typing goes to the draft. Pause to answer."
        while hint not in terminal.text():
            assert typed < TIMEOUT * 20, f"no form. The screen:\n{terminal.text()}"
            terminal.press("x")
            typed += 1
            time.sleep(0.05)
        terminal.press("yes\r")  # goes into the queue
        terminal.wait_until(lambda: "Which note?" in terminal.text() and hint not in terminal.text(), "the pause")
        terminal.press("plum\r\r")
        terminal.wait_for('"title": "plum"')
        terminal.wait_for("x" * min(typed, 40) + "yes")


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
            result, detail = "FAIL", f"{type(error).__name__}: {error}"[:4000].replace("\n", "\n        ")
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
