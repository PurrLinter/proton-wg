"""Terminal output: colours, the live progress bar, prompts and the logging bridge.

Standard library only. Colours and the live progress bar are used when stdout and stderr are a terminal
(and NO_COLOR is not set); otherwise everything falls back to plain, line-by-line output."""

from __future__ import annotations

import asyncio
import getpass
import logging
import os
import re
import shutil
import sys
import time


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
        if (not ui.live or self.closed or self.total <= 0):
            return
        now = time.monotonic()
        if (not force and now - self.last_draw < 0.05):  # at most ~20 redraws per second
            return
        self.last_draw = now
        sys.stdout.write("\r\x1b[2K" + self.render())
        sys.stdout.flush()

    def render(self) -> str:
        ui = self.owner
        columns = max(40, shutil.get_terminal_size((80, 20)).columns - 1)
        fraction = min(1.0, self.done / self.total) if self.total else 1.0
        counter = f"{self.done}/{self.total}" + ("+" if self.more else "")
        percent = f"{int(fraction * 100):>3}%"
        elapsed = time.monotonic() - self.started
        eta = ""
        if (0 < self.done < self.total):
            eta = f"ETA {ui.duration(elapsed / self.done * (self.total - self.done))}"

        label = f"{self.label:<8}"
        bar_width = max(10, min(30, columns // 4))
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
            if (self.owner.live):
                sys.stdout.write("\r\x1b[2K")
                sys.stdout.flush()


class Ui:
    CODES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36"}
    # the word in front of the first colon of a message, ie "ping: ..." -> its colour
    PREFIXES = {"ping": "cyan", "udp": "cyan", "port": "cyan", "servers": "cyan", "config": "cyan", "file": "green",
                "list file": "blue", "list file mode": "blue", "job": "magenta", "resume": "magenta", "revoke": "yellow",
                "skip": "yellow", "cooldown": "yellow", "done": "green", "warning": "yellow", "exception": "red"}

    def __init__(self):
        self.color = False
        self.live = False
        self.verbose = 0
        self.bar = None
        self.busy_text = ""
        self.FULL, self.EMPTY, self.DOT, self.BAD, self.OK_SYMBOL = "#", "-", "|", "x", "ok"

    def setup(self, no_color: bool = False, plain: bool = False, verbose: int = 0) -> None:
        self.verbose = verbose
        terminal = sys.stdout.isatty() and sys.stderr.isatty() and os.environ.get("TERM", "") != "dumb"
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

    # ---- output (the live line is cleared before and redrawn after every message) ----

    def _clear(self) -> None:
        if (self.live and (self.bar is not None or self.busy_text)):
            sys.stdout.write("\r\x1b[2K")
        self.busy_text = ""

    def _redraw(self) -> None:
        if (self.bar is not None):
            self.bar.draw(force = True)
        sys.stdout.flush()

    def say(self, text = "") -> None:
        self._clear()
        sys.stdout.write(self.style(str(text)) + "\n")
        self._redraw()

    def detail(self, text) -> None:
        """Per-item chatter: always printed in plain mode, in the live view only with -v (the bar shows the progress)."""
        if (not self.live or self.verbose >= 1):
            self.say(text)

    def ok(self, text) -> None:
        self._clear()
        sys.stdout.write((f"{self.paint(self.OK_SYMBOL, 'green', 'bold')} " if self.live else "") + str(text) + "\n")
        self._redraw()

    def log(self, text: str, level: int) -> None:
        """Log lines (stderr) that do not tear the progress bar apart."""
        self._clear()
        colour = ("red", "bold") if level >= logging.ERROR else (("yellow",) if level >= logging.WARNING else ("dim",))
        sys.stderr.write(self.paint(text, *colour) + "\n")
        sys.stderr.flush()
        self._redraw()

    def banner(self, title: str) -> None:
        if (self.live):
            width = min(shutil.get_terminal_size((80, 20)).columns - 1, 60)
            sys.stdout.write(f"\n{self.paint(title, 'cyan', 'bold')}\n{self.paint('─' * width if self.OK_SYMBOL == '✔' else '-' * width, 'dim')}\n")
            sys.stdout.flush()

    def busy(self, text: str) -> None:
        """A transient 'working...' line that the next message replaces."""
        if (self.live):
            self._clear()
            self.busy_text = text
            sys.stdout.write(f"{self.paint('›', 'cyan', 'bold')} {text}")
            sys.stdout.flush()

    def reset(self) -> None:
        """Remove any live line (before printing an error, on Ctrl+C)."""
        if (self.bar is not None):
            self.bar.close()
        self._clear()
        sys.stdout.flush()

    # ---- progress ----

    def progress(self, label: str, total: int) -> Progress:
        self._clear()
        if (self.bar is not None):
            self.bar.close()
        bar = Progress(self, label, total)
        if (self.live):
            self.bar = bar
        return bar

    def status(self, text: str) -> None:
        if (self.bar is not None):
            self.bar.status = text
            self.bar.draw()

    async def wait(self, seconds: float, what: str) -> None:
        """Sleep; with the live view the bar shows a countdown."""
        if (not self.live or self.bar is None):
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

    # ---- prompts ----

    def ask(self, label: str, secret: bool = False, plain_prompt = None, hint: str = "") -> str:
        """Text prompt. In the live view the answered prompt is folded into a single summary line."""
        if (not self.live):
            return getpass.getpass(plain_prompt or f"{label} (hidden): ") if secret else input(plain_prompt or f"{label}: ")
        self._clear()
        question = f"? {label} " + (f"({hint}) " if hint else ("(hidden) " if secret else "")) + "› "
        prompt = f"{self.paint('?', 'cyan', 'bold')} {self.paint(label, 'bold')} " + self.paint(f"({hint}) " if hint else ("(hidden) " if secret else ""), "dim") + f"{self.paint('›', 'cyan')} "
        value = getpass.getpass(prompt) if secret else input(prompt)
        columns = max(20, shutil.get_terminal_size((80, 20)).columns)
        rows = max(1, -(-(len(question) + (0 if secret else len(value))) // columns))
        shown = "•" * 8 if secret else value.strip()
        sys.stdout.write(f"\x1b[{rows}A\r\x1b[J{self.paint(self.OK_SYMBOL, 'green', 'bold')} {self.paint(label, 'bold')}  {self.paint(shown, 'cyan')}\n")
        sys.stdout.flush()
        return value

    def confirm(self, question: str, default: bool = True) -> bool:
        """Yes/no answered with a single key (Enter = default)."""
        hint = "Y/n" if default else "y/N"
        if (not self.live):
            answer = input(f"{question} [{hint}]: ").strip().lower()
            return default if answer == "" else answer in ("y", "yes")
        self._clear()
        sys.stdout.write(f"{self.paint('?', 'cyan', 'bold')} {self.paint(question, 'bold')} {self.paint(f'({hint})', 'dim')} {self.paint('›', 'cyan')} ")
        sys.stdout.flush()
        while (True):
            key = self._read_key()
            if (key in ("\x03", "\x04")):
                raise KeyboardInterrupt
            if (key in ("\r", "\n", "")):
                choice = default
            elif (key.lower() == "y"):
                choice = True
            elif (key.lower() == "n"):
                choice = False
            else:
                continue
            break
        columns = max(20, shutil.get_terminal_size((80, 20)).columns)
        rows = max(1, -(-(len(question) + len(hint) + 7) // columns))
        sys.stdout.write(f"\r\x1b[{rows - 1}A\x1b[J" if rows > 1 else "\r\x1b[2K")
        sys.stdout.write(f"{self.paint(self.OK_SYMBOL, 'green', 'bold')} {self.paint(question, 'bold')}  {self.paint('yes' if choice else 'no', 'cyan')}\n")
        sys.stdout.flush()
        return choice

    @staticmethod
    def _read_key() -> str:
        try:
            if (os.name == "nt"):
                import msvcrt
                return msvcrt.getwch()
            import termios
            import tty
            descriptor = sys.stdin.fileno()
            saved = termios.tcgetattr(descriptor)
            try:
                tty.setcbreak(descriptor)  # keeps Ctrl+C working
                return sys.stdin.read(1)
            finally:
                termios.tcsetattr(descriptor, termios.TCSADRAIN, saved)
        except Exception:
            return (input() or "\n")[:1] or "\n"


class UiLogHandler(logging.Handler):
    def emit(self, record):
        try:
            ui.log(self.format(record), record.levelno)
        except Exception:
            self.handleError(record)


ui = Ui()
