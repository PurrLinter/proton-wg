"""Terminal output: colours, the boxed main screen, the live progress bar, prompts and the logging bridge.

Standard library only. When stdout and stderr are a terminal (and the window is big enough, and --plain is not given)
the whole run is shown in a box that fills the window: a log, a progress line and the questions, redrawn when the
window is resized. When the run ends the box is closed and the full log is printed to the normal screen, so nothing
is lost. Otherwise (pipes, --plain, tiny windows) output is plain, line by line."""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import getpass
import logging
import os
import re
import shutil
import sys
import threading
import time

from proton_wg.screen import MIN_COLS, MIN_ROWS, ChoiceList, box, paint_screen, too_small, wrap_ansi

LOG_LINES_KEPT = 2000  # messages kept for the box (the full log is still printed at the end)


class Progress:
    """One live line: label, bar, counter, percentage, ETA and a short status text."""

    def __init__(self, owner, label: str, total: int):
        self.owner = owner
        self.label = label
        self.total = total
        self.done = 0
        self.status = ""
        self.more = False  # the total is not final yet (shown as 50/50+)
        self.counts = ""  # running totals shown in front of the status, ie "12 done . 1 failed"
        self.started = time.monotonic()
        self.last_draw = 0.0
        self.closed = False
        self.draw(force = True)

    def update(self, advance: int = 0, status = None) -> None:
        self.done = min(self.total, self.done + advance) if self.total else self.done + advance
        if (status is not None):
            self.status = status
        self.draw()

    def draw(self, force: bool = False) -> None:
        ui = self.owner
        if (not ui.boxed or self.closed or self.total <= 0):
            return
        now = time.monotonic()
        if (not force and now - self.last_draw < 0.05):  # at most ~20 redraws per second
            return
        self.last_draw = now
        ui.redraw()

    def render(self, columns: int | None = None) -> str:
        ui = self.owner
        columns = columns or max(40, shutil.get_terminal_size((80, 20)).columns - 1)
        fraction = min(1.0, self.done / self.total) if self.total else 1.0
        counter = f"{self.done}/{self.total}" + ("+" if self.more else "")
        percent = f"{int(fraction * 100):>3}%"
        elapsed = time.monotonic() - self.started
        eta = ""
        if (0 < self.done < self.total):
            eta = f"ETA {ui.duration(elapsed / self.done * (self.total - self.done))}"

        label = f"{self.label:<8}"
        bar_width = max(6, min(30, columns // 4))
        fixed = len(label) + 1 + bar_width + 2 + len(percent) + 1 + len(counter) + (len(eta) + 3 if eta else 0)
        text = f"{self.counts} {ui.DOT} {self.status}".strip(f" {ui.DOT}") if (self.counts and self.status) else (self.counts or self.status)
        room = columns - fixed - 3
        if (room < 8):
            text = ""
        elif (len(text) > room):
            text = text[:room - 1] + "…"

        filled = int(round(bar_width * fraction))
        bar = ui.paint(ui.FULL * filled, "green") + ui.paint(ui.EMPTY * (bar_width - filled), "dim")
        line = f"{ui.paint(label, 'cyan', 'bold')} {ui.paint('[', 'dim')}{bar}{ui.paint(']', 'dim')} {ui.paint(percent, 'bold')} {counter}"
        if (eta):
            line += f" {ui.DOT} {ui.paint(eta, 'dim')}"
        if (text):
            line += f" {ui.DOT} {text}"
        return line

    def close(self) -> None:
        if (self.closed):
            return
        self.closed = True
        if (self.owner.bar is self):
            self.owner.bar = None
            self.owner.redraw()


class _LogStream:
    """Stands in for sys.stderr while the box is shown, so a stray warning cannot tear the screen apart."""

    def __init__(self, owner):
        self.owner = owner

    def write(self, text) -> int:
        for line in str(text).splitlines():
            if (line.strip()):
                self.owner.log(line, logging.WARNING)
        return len(text)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False


class Ui:
    CODES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36"}
    # the word in front of the first colon of a message, ie "ping: ..." -> its colour
    PREFIXES = {"ping": "cyan", "udp": "cyan", "port": "cyan", "servers": "cyan", "config": "cyan", "file": "green",
                "list file": "blue", "list file mode": "blue", "job": "magenta", "resume": "magenta", "revoke": "yellow",
                "skip": "yellow", "cooldown": "yellow", "done": "green", "warning": "yellow", "exception": "red",
                "error": "red", "limit": "yellow", "certs": "cyan", "prune": "yellow", "config": "cyan", "proxy": "cyan"}

    def __init__(self):
        self.color = False
        self.live = False   # the terminal can do colours and a box
        self.boxed = False  # the box is on screen right now
        self.verbose = 0
        self.bar = None
        self.busy_text = ""
        self.title = ""
        self.entries = []   # every message of the run, painted (shown in the box, printed at the end)
        self.prompt = None  # a question being asked in the box
        self.FULL, self.EMPTY, self.DOT, self.BAD, self.OK_SYMBOL = "#", "-", "|", "x", "ok"
        self.lock = threading.RLock()
        self._watcher = None
        self._stop = threading.Event()
        self._last_size = None
        self._saved_stderr = None
        self._registered = False
        # the real terminal; tests replace these
        self.write = self._write_stdout
        self.size = self._terminal_size
        self.key_source = None  # None = read the keyboard

    @staticmethod
    def _write_stdout(text: str) -> None:
        sys.stdout.write(text)
        sys.stdout.flush()

    @staticmethod
    def _terminal_size() -> tuple:
        size = shutil.get_terminal_size((80, 24))
        return size.columns, size.lines

    @property
    def unicode(self) -> bool:
        return self.OK_SYMBOL != "ok"

    def setup(self, no_color: bool = False, plain: bool = False, verbose: int = 0) -> None:
        self.verbose = verbose
        terminal = sys.stdout.isatty() and sys.stderr.isatty() and sys.stdin.isatty() and os.environ.get("TERM", "") != "dumb"
        self.color = terminal and not plain and not no_color and not os.environ.get("NO_COLOR")
        self.live = terminal and not plain
        if (self.live and os.name == "nt"):
            try:  # switch the Windows console to ANSI mode
                import ctypes
                kernel = ctypes.windll.kernel32
                handle = kernel.GetStdHandle(-11)
                mode = ctypes.c_ulong()
                kernel.GetConsoleMode(handle, ctypes.byref(mode))
                kernel.SetConsoleMode(handle, mode.value | 0x0004)
            except Exception:
                self.color = self.live = False
        if (self.live and (getattr(sys.stdout, "encoding", "") or "").lower().replace("-", "").startswith("utf")):
            self.FULL, self.EMPTY, self.DOT, self.BAD, self.OK_SYMBOL = "█", "░", "·", "✘", "✔"
        elif (self.live):
            self.DOT, self.BAD, self.OK_SYMBOL = "|", "x", "ok"

    # ---- styling ----

    def paint(self, text, *styles) -> str:
        if (not self.color or not styles):
            return str(text)
        codes = ";".join(self.CODES[name] for name in styles)
        return f"\x1b[{codes}m{text}\x1b[0m"

    def style(self, text: str) -> str:
        """Colours the leading 'label:' of a message and a few keywords. Plain text when colours are off."""
        if (not self.color):
            return text
        match = re.match(r"^(\s*)([A-Za-z][A-Za-z ]*?):(\s|$)", text)
        if (match and match.group(2).lower() in self.PREFIXES):
            label = match.group(2)
            colour = self.PREFIXES[label.lower()]
            text = f"{match.group(1)}{self.paint(label.ljust(9), colour, 'bold')} " + text[match.end():]
        text = re.sub(r"\bOK\b", lambda m: self.paint(m.group(0), "green", "bold"), text)
        text = re.sub(r"\b(FAILED|FAIL|ERROR)\b", lambda m: self.paint(m.group(0), "red", "bold"), text)
        text = re.sub(r"\b(WARNING|NOTE)\b", lambda m: self.paint(m.group(0), "yellow", "bold"), text)
        return text

    @staticmethod
    def duration(seconds: float) -> str:
        seconds = int(max(0, seconds))
        if (seconds >= 3600):
            return f"{seconds // 3600}h{(seconds % 3600) // 60:02d}m"
        if (seconds >= 60):
            return f"{seconds // 60}m{seconds % 60:02d}s"
        return f"{seconds}s"

    # ---- the box ----

    def start_box(self, title: str) -> bool:
        """Takes over the window with the boxed main screen. False (and plain output) when that is not possible."""
        if (not self.live or self.boxed):
            return self.boxed
        cols, rows = self.size()
        if (cols < MIN_COLS or rows < MIN_ROWS):
            return False
        self.title = title
        self.entries = []
        self.boxed = True
        self._last_size = None
        self.write("\x1b[?1049h\x1b[?25l\x1b[2J")  # a screen of its own, no cursor
        self._saved_stderr = sys.stderr
        sys.stderr = _LogStream(self)
        self._stop.clear()
        self._watcher = threading.Thread(target = self._watch, daemon = True)
        self._watcher.start()
        if (not self._registered):
            atexit.register(self.finish)
            self._registered = True
        self.redraw()
        return True

    def finish(self) -> None:
        """Closes the box and prints the whole log on the normal screen, so nothing that was shown is lost."""
        if (not self.boxed):
            return
        self._stop.set()
        if (self._watcher is not None and self._watcher is not threading.current_thread()):
            self._watcher.join(timeout = 1)
        with self.lock:
            self.boxed = False
            self.prompt = None
            entries, self.entries = self.entries, []
            if (self._saved_stderr is not None):
                sys.stderr = self._saved_stderr
                self._saved_stderr = None
            self.write("\x1b[?25h\x1b[?1049l")
            self.write("".join(entry + "\n" for entry in entries))

    def _watch(self) -> None:
        """Redraws when the window is resized, also while the program is busy or waiting for a key."""
        while (not self._stop.wait(0.15)):
            try:
                if (self.boxed and self.size() != self._last_size):
                    self.redraw()
            except Exception:
                pass

    def redraw(self) -> None:
        if (not self.boxed):
            return
        with self.lock:
            cols, rows = self.size()
            if ((cols, rows) != self._last_size):
                self.write("\x1b[2J")  # the window changed: clear, then draw for the new size
                self._last_size = (cols, rows)
            self.write(paint_screen(self.compose(cols, rows)))

    def _status_line(self, width: int) -> str:
        if (self.bar is not None):
            return self.bar.render(width)
        if (self.busy_text):
            return f"{self.paint('›', 'cyan', 'bold')} {self.busy_text}"
        return ""

    def _prompt_lines(self, width: int) -> list[str]:
        prompt = self.prompt
        if (not prompt):
            return []
        lines = wrap_ansi(f"{self.paint('?', 'cyan', 'bold')} {self.paint(prompt['question'], 'bold')}", width)
        if (prompt.get("list") is not None):
            lines += prompt["list"].lines(width, self.OK_SYMBOL, self.BAD, self.paint)
            if (prompt["list"].message):
                lines.append(self.paint(prompt["list"].message, "red"))
        else:
            shown = "•" * len(prompt["text"]) if prompt["secret"] else prompt["text"]
            tail = shown[-max(1, width - 6):]
            lines.append(f"  {self.paint('›', 'cyan')} {tail}_")
        return lines

    def compose(self, cols: int, rows: int) -> list[str]:
        """The whole screen for a window of cols x rows: always exactly that size."""
        if (cols < MIN_COLS or rows < MIN_ROWS):
            return too_small(cols, rows)
        inner_w, inner_h = cols - 4, rows - 2
        prompt = self._prompt_lines(inner_w)
        reserved = 2 + ((len(prompt) + 1) if prompt else 0)  # the rule, the status line, and the question with a blank line
        log_h = max(1, inner_h - reserved)
        wrapped = []
        for entry in self.entries[-300:]:
            wrapped.extend(wrap_ansi(entry, inner_w))
        shown = wrapped[-log_h:]
        lines = shown + [""] * (log_h - len(shown)) + ([""] + prompt if prompt else [])
        lines += [self.paint(("─" if self.unicode else "-") * inner_w, "dim"), self._status_line(inner_w)]
        hint = self.prompt["hint"] if self.prompt else "Ctrl+C to stop"
        return box(lines, cols, rows, self.title, hint, self.unicode)

    # ---- output ----

    def _emit(self, text: str, stream = None) -> None:
        """One finished message."""
        if (self.boxed):
            with self.lock:
                self.entries.append(text)
                if (len(self.entries) > LOG_LINES_KEPT):
                    del self.entries[:len(self.entries) - LOG_LINES_KEPT]
                self.busy_text = ""
            self.redraw()
        else:
            (stream or sys.stdout).write(text + "\n")
            (stream or sys.stdout).flush()

    def _clear(self) -> None:
        self.busy_text = ""

    def say(self, text = "") -> None:
        self._emit(self.style(str(text)))

    def detail(self, text) -> None:
        """Per-item chatter: always printed in plain mode, in the box only with -v (the bar shows the progress)."""
        if (not self.boxed or self.verbose >= 1):
            self.say(text)

    def ok(self, text) -> None:
        self._emit((f"{self.paint(self.OK_SYMBOL, 'green', 'bold')} " if self.live else "") + str(text))

    def log(self, text: str, level: int) -> None:
        """Log lines (stderr in plain mode, the box otherwise)."""
        colour = ("red", "bold") if level >= logging.ERROR else (("yellow",) if level >= logging.WARNING else ("dim",))
        self._emit(self.paint(text, *colour), sys.stderr)

    def error(self, message: str, hint: str = "") -> None:
        """A problem explained in plain words (stderr in plain mode)."""
        text = self.paint("error: ", "red", "bold") + message + (("\n" + self.paint("  " + hint, "dim")) if hint else "")
        self._emit(text, sys.stderr)

    def banner(self, title: str) -> None:
        self.start_box(title)

    def busy(self, text: str) -> None:
        """A transient 'working...' line that the next message replaces."""
        if (self.boxed):
            self.busy_text = text
            self.redraw()

    def reset(self) -> None:
        """Remove any live line (before printing an error, on Ctrl+C)."""
        if (self.bar is not None):
            self.bar.close()
        self.busy_text = ""
        self.redraw()

    # ---- progress ----

    def progress(self, label: str, total: int) -> Progress:
        self._clear()
        if (self.bar is not None):
            self.bar.close()
        bar = Progress(self, label, total)
        if (self.boxed):
            self.bar = bar
            bar.draw(force = True)  # it drew itself once before it was registered, so draw it again now it is shown
        return bar

    def status(self, text: str) -> None:
        if (self.bar is not None):
            self.bar.status = text
            self.bar.draw()

    async def wait(self, seconds: float, what: str) -> None:
        """Sleep; in the box the bar shows a countdown."""
        if (not self.boxed or self.bar is None):
            await asyncio.sleep(seconds)
            return
        end = time.monotonic() + seconds
        while (True):
            left = end - time.monotonic()
            if (left <= 0):
                break
            if (self.bar is not None):
                self.bar.status = f"{what} {left:.0f}s"
                self.bar.draw()
            await asyncio.sleep(min(0.25, left))

    # ---- questions ----

    def _read(self):
        return (self.key_source or self.read_key_event)(0.1)

    def _ask_in_box(self, prompt: dict, handle, finished) -> None:
        """Runs a question in the box: keys go to 'handle' until 'finished()' says it is answered."""
        self.prompt = prompt
        try:
            with (contextlib.nullcontext() if self.key_source else self.raw_keys()):
                self.redraw()
                while (not finished()):
                    key = self._read()
                    if (key is None):
                        continue  # no key yet; the watcher thread redraws on a resize
                    if (key == "ctrl-c"):
                        raise KeyboardInterrupt
                    with self.lock:
                        handle(key)
                    self.redraw()
        finally:
            self.prompt = None

    def ask(self, label: str, secret: bool = False, plain_prompt = None, hint: str = "") -> str:
        """Text question. In the box the answered question is folded into one line of the log."""
        if (not self.boxed):
            return getpass.getpass(plain_prompt or f"{label} (hidden): ") if secret else input(plain_prompt or f"{label}: ")
        state = {"text": "", "secret": secret, "question": label + (f" ({hint})" if hint else ""), "hint": "type, Enter to confirm", "done": False}

        def handle(key):
            if (key == "enter"):
                state["done"] = True
            elif (key == "backspace"):
                state["text"] = state["text"][:-1]
            elif (len(key) == 1 and key.isprintable()):
                state["text"] += key
            elif (key == "space"):
                state["text"] += " "

        self._ask_in_box(state, handle, lambda: state["done"])
        shown = "•" * 8 if secret else state["text"].strip()
        self._emit(f"{self.paint(self.OK_SYMBOL, 'green', 'bold')} {self.paint(label, 'bold')}  {self.paint(shown, 'cyan')}")
        return state["text"]

    def choose(self, question: str, options: list[str], default: int = 0) -> int:
        """A list chosen with the arrow keys (or its number). Returns the 0-based index. Esc = the default."""
        if (not self.boxed):
            sys.stdout.write(question + "\n")
            for number, text in enumerate(options, 1):
                sys.stdout.write(f"  {number}) {text}\n")
            sys.stdout.flush()
            while (True):
                answer = input(f"Choose 1-{len(options)} [{default + 1}]: ").strip()
                if (answer == ""):
                    return default
                if (answer.isdigit() and 1 <= int(answer) <= len(options)):
                    return int(answer) - 1
        choices = ChoiceList(list(options), cursor = default)
        state = {"question": question, "list": choices, "hint": "up/down choose  Enter select  Esc default"}
        self._ask_in_box(state, choices.apply, lambda: bool(choices.result))
        index = default if choices.result == "cancel" else choices.cursor
        self._emit(f"{self.paint(self.OK_SYMBOL, 'green', 'bold')} {self.paint(question, 'bold')}  {self.paint(options[index], 'cyan')}")
        return index

    def confirm(self, question: str, default: bool = True) -> bool:
        """Yes or no, chosen with the arrow keys (or y / n). Esc = the default."""
        if (not self.boxed):
            hint = "Y/n" if default else "y/N"
            answer = input(f"{question} [{hint}]: ").strip().lower()
            return default if answer == "" else answer in ("y", "yes")
        choices = ChoiceList(["Yes", "No"], cursor = 0 if default else 1)
        state = {"question": question, "list": choices, "hint": "up/down choose  Enter select  y / n  Esc default"}

        def handle(key):
            if (key.lower() == "y"):
                choices.cursor, choices.result = 0, "done"
            elif (key.lower() == "n"):
                choices.cursor, choices.result = 1, "done"
            else:
                choices.apply(key)

        self._ask_in_box(state, handle, lambda: bool(choices.result))
        answer = default if choices.result == "cancel" else choices.cursor == 0
        self._emit(f"{self.paint(self.OK_SYMBOL, 'green', 'bold')} {self.paint(question, 'bold')}  {self.paint('yes' if answer else 'no', 'cyan')}")
        return answer

    # ---- keyboard ----

    _raw = False  # True while raw_keys() holds the terminal in single-key mode

    def raw_keys(self):
        """Hold the terminal in single-key mode for a whole screen (otherwise keys typed or pasted quickly between
        two reads would be echoed and line-buffered). Use as: with ui.raw_keys(): ... ui.read_key_event() ..."""
        import contextlib

        @contextlib.contextmanager
        def manager():
            if (os.name == "nt"):
                yield
                return
            import termios
            import tty
            descriptor = sys.stdin.fileno()
            saved = termios.tcgetattr(descriptor)
            try:
                tty.setcbreak(descriptor)
                self._raw = True
                yield
            finally:
                self._raw = False
                termios.tcsetattr(descriptor, termios.TCSADRAIN, saved)
        return manager()

    def read_key_event(self, timeout: float | None = None) -> str | None:
        """One key press as a name: up, down, left, right, enter, space, esc, backspace, ctrl-c or the character itself.
        With a timeout (seconds) it returns None when no key came, so a caller can check for a window resize."""
        if (os.name == "nt"):
            import msvcrt
            import time
            if (timeout is not None):
                end = time.monotonic() + timeout
                while (not msvcrt.kbhit()):
                    if (time.monotonic() >= end):
                        return None
                    time.sleep(0.02)
            char = msvcrt.getwch()
            if (char in ("\x00", "\xe0")):
                return {"H": "up", "P": "down", "M": "right", "K": "left"}.get(msvcrt.getwch(), "other")
            return {"\r": "enter", " ": "space", "\x1b": "esc", "\x08": "backspace", "\x03": "ctrl-c"}.get(char, char)
        import select
        import termios
        import tty
        descriptor = sys.stdin.fileno()
        saved = None
        if (not self._raw):
            saved = termios.tcgetattr(descriptor)
            tty.setcbreak(descriptor)
        try:
            if (timeout is not None and not select.select([descriptor], [], [], timeout)[0]):
                return None
            char = os.read(descriptor, 1).decode(errors = "ignore")
            if (char == "\x1b"):
                if (select.select([descriptor], [], [], 0.05)[0]):
                    rest = os.read(descriptor, 2).decode(errors = "ignore")
                    return {"[A": "up", "[B": "down", "[C": "right", "[D": "left"}.get(rest, "other")
                return "esc"
            return {"\r": "enter", "\n": "enter", " ": "space", "\x7f": "backspace", "\x08": "backspace", "\x03": "ctrl-c", "": "ctrl-c"}.get(char, char)
        finally:
            if (saved is not None):
                termios.tcsetattr(descriptor, termios.TCSADRAIN, saved)


class UiLogHandler(logging.Handler):
    def emit(self, record):
        try:
            ui.log(self.format(record), record.levelno)
        except Exception:
            self.handleError(record)


ui = Ui()
