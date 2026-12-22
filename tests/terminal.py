"""A terminal for checks: runs a program in it, presses keys, and tells what is on the screen.

    with Terminal(command, folder, env) as terminal:
        terminal.wait_for("Ask Proteus")
        terminal.press("hello\\r")
        terminal.wait_for("You said hello")

It needs only Python's standard library. The program sees a real terminal: a pseudoconsole (ConPTY) on Windows and a
pty on the other systems.
"""

from __future__ import annotations

import base64
import codecs
import contextlib
import os
import select
import re
import signal
import subprocess
import sys
import threading
import time
import unicodedata

# Everything that a program sends besides text begins with ESC: control sequences, which end with a letter, longer
# messages such as the title of the window, and single commands.
SEQUENCE = re.compile(
    r"\x1b\[(?P<private>[<=>?]?)(?P<numbers>[\d;:]*)(?P<extra>[ -/]*)(?P<letter>[@-~])"
    r"|\x1b[\]PX^_].*?(?:\x07|\x1b\\)"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b(?![\[\]PX^_])(?P<command>[0-~])", re.DOTALL)
UNFINISHED = re.compile(r"\x1b(?:\[[<=>?]?[\d;:]*[ -/]*|[\]PX^_].*|[ -/]*)", re.DOTALL)  # its rest may still arrive


def width(character: str) -> int:
    """How many columns a character takes."""
    if unicodedata.combining(character) or character in "\u200d\ufe0f":
        return 0
    return 2 if unicodedata.east_asian_width(character) in "WF" else 1


class Screen:
    """Works out from the output of a program what a terminal shows. Colors are left out."""

    def __init__(self, columns: int, rows: int):
        self.columns, self.rows = columns, rows
        self.lines = self._empty_lines()
        # The lines and the cursor of the normal screen, while the alternate one is shown
        self.normal: tuple[list[list[str]], int, int] | None = None
        self.row = self.column = 0
        self.top, self.bottom = 0, rows - 1  # the lines that scroll
        self.saved = (0, 0)
        self.unfinished = ""  # the beginning of a sequence whose rest hasn't arrived
        self.unknown: set[str] = set()
        # What the program has changed for the keys, the mouse, the cursor and the screen: private modes by their
        # number, and "keyboard" for the settings of the Kitty keyboard protocol
        self.changed: set[str] = set()
        self.keyboards = 0
        self.clipboard: str | None = None  # what the program has asked the terminal to copy (OSC 52)
        # How the program has told the user something, and its statuses (OSC 7501)
        self.bells = 0
        self.notifications: list[str] = []  # OSC 9
        self.statuses: list[str] = []
        self.answers = ""  # to questions of the program, such as which modes the terminal knows

    def text(self) -> str:
        return "\n".join("".join(line).rstrip() for line in self.lines)

    def write(self, text: str) -> None:
        text, self.unfinished = self.unfinished + text, ""
        position = 0
        while position < len(text):
            if text[position] != "\x1b":
                self._put(text[position])
                position += 1
                continue
            sequence = SEQUENCE.match(text, position)
            if not sequence and UNFINISHED.fullmatch(text, position):
                self.unfinished = text[position:]
                return
            if not sequence:
                self.unknown.add(repr(text[position:position + 2]))
                position += 1
                continue
            position = sequence.end()
            if sequence["letter"]:
                self._control(sequence["private"] + sequence["extra"], sequence["numbers"], sequence["letter"])
            elif sequence["command"]:
                self._command(sequence["command"])
            elif sequence.group().startswith("\x1b]"):
                self._message(*sequence.group()[2:].rstrip("\x07\x1b\\").partition(";")[::2])

    def resize(self, columns: int, rows: int) -> None:
        """Changes the size. What doesn't fit any more is gone. Terminals differ there, but programs draw all of it again."""
        def fitted(lines: list[list[str]]) -> list[list[str]]:
            return [(line + [" "] * columns)[:columns] for line in (lines + [[]] * rows)[:rows]]

        self.columns, self.rows = columns, rows
        self.top, self.bottom = 0, rows - 1
        self.lines = fitted(self.lines)
        self._move(self.row, self.column)
        if self.normal:
            lines, row, column = self.normal
            self.normal = fitted(lines), min(row, rows - 1), min(column, columns - 1)

    def _empty_lines(self) -> list[list[str]]:
        return [[" "] * self.columns for _ in range(self.rows)]

    def _message(self, number: str, text: str) -> None:
        if number == "52":
            self.clipboard = base64.b64decode(text.removeprefix("c;")).decode()
        elif number == "9":
            self.notifications.append(text)
        elif number == "7501" and text.startswith("state="):
            self.statuses.append(text.split(":")[0].removeprefix("state="))

    def _put(self, character: str) -> None:
        if character == "\a":
            self.bells += 1
        elif character == "\r":
            self.column = 0
        elif character == "\n":
            self._line_feed()
        elif character == "\b":
            self.column = max(0, min(self.column, self.columns - 1) - 1)
        elif character == "\t":
            self.column = min(self.columns - 1, (self.column // 8 + 1) * 8)
        elif character >= " " and character != "\x7f":
            columns = width(character)
            if columns == 0:  # belongs to the character in front of it
                if self.column > 0:
                    self.lines[self.row][self.column - 1] += character
                return
            if self.column + columns > self.columns:
                self.column = 0
                self._line_feed()
            self._replace(self.column, self.column + columns, [character] + [""] * (columns - 1))
            self.column += columns

    def _replace(self, first: int, last: int, cells: list[str]) -> None:
        """Changes a part of the current line. If that cuts a wide character in half, its other half goes, too."""
        line = self.lines[self.row]
        if line[first] == "":
            line[first - 1] = " "
        if last < self.columns and line[last] == "":
            line[last] = " "
        line[first:last] = cells

    def _line_feed(self) -> None:
        if self.row == self.bottom:
            self._scroll(self.top, 1)
        else:
            self.row = min(self.rows - 1, self.row + 1)

    def _scroll(self, top: int, count: int) -> None:
        """Moves the lines from `top` to the bottom up by `count`, or down if it is negative."""
        for _ in range(min(abs(count), self.rows)):
            del self.lines[top if count > 0 else self.bottom]
            self.lines.insert(self.bottom if count > 0 else top, [" "] * self.columns)

    def _move(self, row: int, column: int) -> None:
        self.row = min(max(row, 0), self.rows - 1)
        self.column = min(max(column, 0), self.columns - 1)

    def _command(self, letter: str) -> None:
        if letter == "7":
            self.saved = (self.row, self.column)
        elif letter == "8":
            self._move(*self.saved)
        elif letter == "D":
            self._line_feed()
        elif letter == "E":
            self._put("\r")
            self._line_feed()
        elif letter == "M":
            if self.row == self.top:
                self._scroll(self.top, -1)
            else:
                self.row = max(0, self.row - 1)
        elif letter not in "=>\\":  # modes of the number pad, and the end of a message
            self.unknown.add(f"ESC {letter}")

    def _control(self, kind: str, numbers: str, letter: str) -> None:
        if kind:  # modes and questions change no text
            if kind == "?" and letter in "hl":
                for mode in numbers.split(";"):
                    self._set_mode(mode, letter == "h")
            elif kind == "?$" and letter == "p":  # is this mode on?
                self.answers += f"\x1b[?{numbers};{1 if numbers in self.changed else 2}$y"
            elif kind in "<>" and letter == "u":  # each ">" adds settings to a stack, and "<" takes them off again
                self.keyboards = self.keyboards + 1 if kind == ">" else max(0, self.keyboards - int(numbers or 1))
                self._mark_changed("keyboard", self.keyboards > 0)
            return
        values = [int(number or 0) for number in re.split("[;:]", numbers)]
        count = max(1, values[0])  # most sequences take 0 for 1
        line, column = self.lines[self.row], min(self.column, self.columns - 1)
        if letter == "c":  # what are you?
            self.answers += "\x1b[?62c"
        elif letter in "Hf":
            self._move(count - 1, values[1] - 1 if len(values) > 1 else 0)
        elif letter in "AB":
            self._move(self.row + (count if letter == "B" else -count), column)
        elif letter in "CD":
            self._move(self.row, column + (count if letter == "C" else -count))
        elif letter == "G":
            self._move(self.row, count - 1)
        elif letter == "d":
            self._move(count - 1, column)
        elif letter in "JK":
            first, last = {0: (column, self.columns), 1: (0, column + 1)}.get(values[0], (0, self.columns))
            self._replace(first, last, [" "] * (last - first))
            if letter == "J":
                rows = {0: range(self.row + 1, self.rows), 1: range(self.row)}.get(values[0], range(self.rows))
                for row in rows:
                    self.lines[row] = [" "] * self.columns
        elif letter == "X":
            count = min(count, self.columns - column)
            self._replace(column, column + count, [" "] * count)
        elif letter == "P":
            self._replace(column, column + count, [])
            line.extend([" "] * (self.columns - len(line)))
        elif letter == "@":
            self._replace(column, column, [" "] * count)
            del line[self.columns:]
        elif letter in "LM":
            if self.top <= self.row <= self.bottom:
                self._scroll(self.row, count if letter == "M" else -count)
        elif letter in "ST":
            self._scroll(self.top, count if letter == "S" else -count)
        elif letter == "r":
            self.top, self.bottom = count - 1, (values[1] if len(values) > 1 and values[1] else self.rows) - 1
            self._move(0, 0)
        elif letter not in "mcnthl":  # colors, questions and modes
            self.unknown.add(f"ESC [ {letter}")

    def _set_mode(self, mode: str, on: bool) -> None:
        if mode == "1049":
            self._show_alternate(on)
        self._mark_changed(mode, on != (mode in ("7", "25")))  # at first, long lines wrap and the cursor shows

    def _mark_changed(self, what: str, changed: bool) -> None:
        (self.changed.add if changed else self.changed.discard)(what)

    def _show_alternate(self, show: bool) -> None:
        if show and not self.normal:
            self.normal = self.lines, self.row, self.column
            self.lines = self._empty_lines()
        elif not show and self.normal:
            self.lines, self.row, self.column = self.normal
            self.normal = None


class UnixProgram:
    """A program in a pty."""

    def __init__(self, command: list[str], folder: str, env: dict[str, str], columns: int, rows: int):
        import fcntl
        import pty
        import struct
        import termios

        self.terminal, program_end = pty.openpty()
        fcntl.ioctl(program_end, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
        # Ctrl+C only reaches a program that belongs to the terminal. It has to say so itself before it starts.
        start = ("import fcntl, os, sys, termios; fcntl.ioctl(0, termios.TIOCSCTTY, 0); "
                 "os.execvp(sys.argv[1], sys.argv[1:])")
        self.process = subprocess.Popen([sys.executable, "-I", "-c", start, *command], cwd=folder, env=env,
                                        stdin=program_end, stdout=program_end, stderr=program_end,
                                        start_new_session=True)
        os.close(program_end)
        self.hung_up = False

    def read(self) -> bytes:
        while not self.hung_up:
            if select.select([self.terminal], [], [], 0.05)[0]:
                try:
                    return os.read(self.terminal, 65536)
                except OSError:  # this is how Linux reports that the program has closed the terminal
                    return b""
        self.close()  # here, because it would stay open while another thread reads from it
        return b""

    def write(self, data: bytes) -> None:
        os.write(self.terminal, data)

    def resize(self, columns: int, rows: int) -> None:
        import fcntl
        import struct
        import termios

        fcntl.ioctl(self.terminal, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))

    def exit_code(self) -> int | None:
        return self.process.poll()

    def crash(self, _text: str) -> None:
        """Ends the program as if it had used memory that isn't there."""
        self.process.send_signal(signal.SIGSEGV)

    def settings(self) -> list:
        """The settings of the terminal, such as whether it shows what is typed."""
        import termios

        return termios.tcgetattr(self.terminal)

    def end(self) -> None:
        """Ends the program, if it still runs, and with it the output."""
        if self.exit_code() is None:
            self.process.kill()
            self.process.wait()

    def hang_up(self) -> None:
        """Takes the terminal away. The program goes on until it notices."""
        self.hung_up = True

    def close(self) -> None:
        if self.terminal >= 0:
            os.close(self.terminal)
        self.terminal = -1


class WindowsProgram:
    """A program in a pseudoconsole. Python has no functions for those, so this calls Windows itself."""

    def __init__(self, command: list[str], folder: str, env: dict[str, str], columns: int, rows: int, desktop: str = ""):
        import ctypes
        import msvcrt
        from ctypes import wintypes

        class Size(ctypes.Structure):
            _fields_ = [("columns", ctypes.c_short), ("rows", ctypes.c_short)]

        class StartupInfo(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD), ("reserved", wintypes.LPWSTR), ("desktop", wintypes.LPWSTR),
                        ("title", wintypes.LPWSTR), ("position", wintypes.DWORD * 7), ("flags", wintypes.DWORD),
                        ("show_window", wintypes.WORD), ("reserved_size", wintypes.WORD),
                        ("reserved_data", ctypes.c_void_p), ("handles", wintypes.HANDLE * 3),
                        ("attributes", ctypes.c_void_p)]

        class ProcessInfo(ctypes.Structure):
            _fields_ = [("process", wintypes.HANDLE), ("thread", wintypes.HANDLE),
                        ("process_id", wintypes.DWORD), ("thread_id", wintypes.DWORD)]

        self.ctypes, self.Size = ctypes, Size
        self.kernel32 = kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreatePseudoConsole.argtypes = [Size, wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p]
        kernel32.CreatePseudoConsole.restype = ctypes.c_long
        kernel32.ResizePseudoConsole.argtypes = [wintypes.HANDLE, Size]
        kernel32.ResizePseudoConsole.restype = ctypes.c_long
        kernel32.ClosePseudoConsole.argtypes = [wintypes.HANDLE]
        kernel32.ClosePseudoConsole.restype = None
        kernel32.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, wintypes.HANDLE,
                                                       ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                               ctypes.c_void_p]
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD,
                                              ctypes.c_void_p]
        kernel32.GetProcessIoCounters.argtypes = [wintypes.HANDLE, ctypes.c_void_p]

        def check(succeeded) -> None:
            if not succeeded:
                raise ctypes.WinError(ctypes.get_last_error())

        # One pipe for the keys and one for the output, each with an end for the console and one for us
        console_input, keys, output, console_output = (wintypes.HANDLE() for _ in range(4))
        check(kernel32.CreatePipe(ctypes.byref(console_input), ctypes.byref(keys), None, 0))
        check(kernel32.CreatePipe(ctypes.byref(output), ctypes.byref(console_output), None, 0))
        self.console = wintypes.HANDLE()
        error = kernel32.CreatePseudoConsole(Size(columns, rows), console_input, console_output, 0,
                                             ctypes.byref(self.console))
        if error:
            raise OSError(f"CreatePseudoConsole failed with {error & 0xffffffff:#x}")

        size = ctypes.c_size_t()
        kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))  # only tells the size
        attributes = ctypes.create_string_buffer(size.value)
        check(kernel32.InitializeProcThreadAttributeList(attributes, 1, 0, ctypes.byref(size)))
        PSEUDOCONSOLE = 0x20016
        check(kernel32.UpdateProcThreadAttribute(attributes, 0, PSEUDOCONSOLE, self.console,
                                                 ctypes.sizeof(self.console), None, None))
        startup = StartupInfo()
        startup.size = ctypes.sizeof(startup)
        startup.flags = 0x100  # STARTF_USESTDHANDLES without handles: the program must not get the caller's
        startup.attributes = ctypes.addressof(attributes)
        startup.desktop = desktop or None
        variables = "".join(f"{name}={env[name]}\0" for name in sorted(env, key=str.upper)) + "\0"
        process = ProcessInfo()
        # Programs inherit it if whatever has started us had turned Ctrl+C off. In a real terminal it is on.
        kernel32.SetConsoleCtrlHandler(None, False)
        EXTENDED_STARTUPINFO, UNICODE_ENVIRONMENT = 0x80000, 0x400
        check(kernel32.CreateProcessW(None, ctypes.create_unicode_buffer(subprocess.list2cmdline(command)), None, None,
                                      False, EXTENDED_STARTUPINFO | UNICODE_ENVIRONMENT,
                                      ctypes.create_unicode_buffer(variables, len(variables)), folder,
                                      ctypes.byref(startup), ctypes.byref(process)))
        self.process = process.process
        self.code: int | None = None
        for handle in (process.thread, console_input, console_output):
            kernel32.CloseHandle(handle)
        self.keys = msvcrt.open_osfhandle(keys.value, 0)
        self.output = msvcrt.open_osfhandle(output.value, os.O_RDONLY)

    def read(self) -> bytes:
        try:
            return os.read(self.output, 65536)
        except OSError:
            return b""

    def write(self, data: bytes) -> None:
        os.write(self.keys, data)

    def resize(self, columns: int, rows: int) -> None:
        self.kernel32.ResizePseudoConsole(self.console, self.Size(columns, rows))

    def exit_code(self) -> int | None:
        if self.code is None and self.kernel32.WaitForSingleObject(self.process, 0) == 0:
            code = self.ctypes.c_ulong()
            self.kernel32.GetExitCodeProcess(self.process, self.ctypes.byref(code))
            self.code = code.value
        return self.code

    def requests(self) -> int:
        """How often the program has asked Windows for something else than reading or writing, such as the number of keys."""
        counters = (self.ctypes.c_ulonglong * 6)()
        self.kernel32.GetProcessIoCounters(self.process, counters)
        return counters[2]

    def hang_up(self) -> None:
        """Takes the console away. The program goes on until it notices: only a console that closes tells its programs."""
        host = self.ctypes.cast(self.console, self.ctypes.POINTER(self.ctypes.c_void_p))[2]  # its process
        self.kernel32.TerminateProcess(host, 1)

    def crash(self, text: str) -> None:
        """Takes the memory with this text away from the program, which crashes when it uses the text again."""
        import struct

        ctypes, kernel32 = self.ctypes, self.kernel32
        COMMITTED, READ_AND_WRITE, NO_ACCESS, PAGE = 0x1000, 4, 1, 4096
        region = ctypes.create_string_buffer(48)  # a MEMORY_BASIC_INFORMATION
        start = pages = 0
        while kernel32.VirtualQueryEx(self.process, start, region, len(region)):
            base, size, state, access = struct.unpack("<Q16xQII", region.raw[:40])
            start = base + size
            if state != COMMITTED or access != READ_AND_WRITE or size > 1 << 28:
                continue
            memory = ctypes.create_string_buffer(size)
            if not kernel32.ReadProcessMemory(self.process, base, memory, size, None):
                continue
            for found in re.finditer(re.escape(text.encode()), memory.raw):
                page = (base + found.start()) // PAGE * PAGE
                pages += bool(kernel32.VirtualProtectEx(self.process, page, PAGE, NO_ACCESS, ctypes.byref(ctypes.c_ulong())))
        assert pages, f"the program has no {text!r} in its memory"

    def end(self) -> None:
        if self.exit_code() is None:
            self.kernel32.TerminateProcess(self.process, 1)
            self.kernel32.WaitForSingleObject(self.process, 10000)
            self.exit_code()
        if self.console:
            self.kernel32.ClosePseudoConsole(self.console)  # the output ends only now
            self.console = None

    def close(self) -> None:
        self.kernel32.CloseHandle(self.process)
        os.close(self.keys)
        os.close(self.output)


class WindowsClipboard:
    """A clipboard of its own for the programs of a check, so that the one of the user stays as it is."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes

        self.ctypes = ctypes
        self.user32 = user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.kernel32 = kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        user32.CreateWindowStationW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
        user32.CreateDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD,
                                          wintypes.DWORD, ctypes.c_void_p]
        for function in (user32.CreateWindowStationW, user32.CreateDesktopW, user32.GetProcessWindowStation,
                         user32.GetClipboardData, kernel32.GlobalLock):
            function.restype = wintypes.HANDLE
        for function in (user32.SetProcessWindowStation, user32.OpenClipboard, kernel32.GlobalLock, kernel32.GlobalUnlock):
            function.argtypes = [wintypes.HANDLE]
        user32.GetUserObjectInformationW.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                                     ctypes.c_void_p]
        self.home = user32.GetProcessWindowStation()
        self.station = user32.CreateWindowStationW(None, 0, 0x37F, None)  # with all rights
        name = ctypes.create_unicode_buffer(256)
        NAME = 2
        if not self.station or not user32.GetUserObjectInformationW(self.station, NAME, name, 512, None):
            raise ctypes.WinError(ctypes.get_last_error())
        self.desktop = f"{name.value}\\checks"  # for the programs
        user32.SetProcessWindowStation(self.station)
        try:
            if not user32.CreateDesktopW("checks", None, None, 0, 0x1FF, None):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            user32.SetProcessWindowStation(self.home)

    def text(self) -> str | None:
        UNICODE_TEXT = 13
        self.user32.SetProcessWindowStation(self.station)
        try:
            if not self.user32.OpenClipboard(None):
                return None
            data = self.user32.GetClipboardData(UNICODE_TEXT)
            text = self.ctypes.wstring_at(self.kernel32.GlobalLock(data)) if data else None
            if data:
                self.kernel32.GlobalUnlock(data)
            self.user32.CloseClipboard()
            return text
        finally:
            self.user32.SetProcessWindowStation(self.home)


class Terminal:
    """The program and its terminal. The program ends with the `with` block, if it still runs then."""

    def __init__(self, command: list[str], folder: str, env: dict[str, str], columns: int = 100, rows: int = 30,
                 timeout: float = 60, answers: bool = os.name != "nt", **options):
        self.timeout = timeout  # seconds, for everything it waits for
        self.answers = answers  # questions of the program; on Windows, the console does that
        self.screen = Screen(columns, rows)
        self.program = (WindowsProgram if os.name == "nt" else UnixProgram)(command, folder, env, columns, rows, **options)
        self.lock = threading.Lock()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def __enter__(self) -> Terminal:
        return self

    def __exit__(self, *_) -> None:
        self.program.end()
        self.reader.join(5)
        if not self.reader.is_alive():
            self.program.close()

    def _read(self) -> None:
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        while data := self.program.read():
            with self.lock:
                self.screen.write(decoder.decode(data))
                answers, self.screen.answers = self.screen.answers, ""
            if answers and self.answers:
                with contextlib.suppress(OSError):  # it may have ended by now
                    self.program.write(answers.encode())

    def press(self, keys: str) -> None:
        """Presses keys: "\\r" is Enter, "\\x1b" is Esc and "\\x03" is Ctrl+C."""
        self.program.write(keys.encode())

    def focus(self, here: bool) -> None:
        """Reports that the terminal has got the focus or lost it, as terminals do while a program wants to know."""
        if "1004" in self.changed_modes():
            self.press("\x1b[I" if here else "\x1b[O")

    def resize(self, columns: int, rows: int) -> None:
        with self.lock:
            self.screen.resize(columns, rows)
        self.program.resize(columns, rows)

    def text(self) -> str:
        """What is on the screen now, one line per row."""
        with self.lock:
            return self.screen.text()

    def shows_alternate_screen(self) -> bool:
        with self.lock:
            return self.screen.normal is not None

    def changed_modes(self) -> set[str]:
        """What the program has changed for the keys, the mouse, the cursor and the screen and not put back."""
        with self.lock:
            return set(self.screen.changed)

    def modes(self) -> set[str]:
        """The same without what changes with each frame."""
        return self.changed_modes() - {"25", "2026"}

    def makes_signals(self) -> bool:
        """Whether Ctrl+C is a signal at the moment, and not a key. Only for Unix."""
        import termios
        return bool(termios.tcgetattr(self.program.terminal)[3] & termios.ISIG)

    def wait_until(self, condition, what: str) -> None:
        end = time.monotonic() + self.timeout
        while not condition():
            if time.monotonic() > end:
                with self.lock:
                    screen, unknown = self.screen.text(), ", ".join(sorted(self.screen.unknown))
                code = self.program.exit_code()
                ended = "" if code is None else f"The program has ended with exit code {code}. "
                raise AssertionError(f"waited {self.timeout:g} s for {what}. {ended}The screen"
                                     f"{unknown and ' without ' + unknown}:\n{screen}")
            time.sleep(0.02)

    def wait_for(self, text: str) -> None:
        """Waits until this text is on the screen."""
        self.wait_until(lambda: text in self.text(), repr(text))

    def wait_for_exit(self) -> int:
        """Waits until the program has ended and all its output is on the screen. Returns its exit code."""
        self.wait_until(lambda: self.program.exit_code() is not None, "the end of the program")
        self.program.end()
        self.reader.join(5)
        return self.program.exit_code()
