"""Shared pieces of the boxed terminal screens: the frame, text wrapping that understands colours, and the
arrow-key choice list. Used by the settings menu (tui.py) and by the main screen of the app (ui.py).

Everything here is built from plain lines (lists of strings), so it can be tested without a terminal."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
MIN_COLS, MIN_ROWS = 44, 12


def visible_len(text: str) -> int:
    return len(ANSI.sub("", text))


def clip(text: str, width: int) -> str:
    """Plain text cut to 'width' characters, with ... when something was cut."""
    if (len(text) <= width):
        return text
    return text[:max(0, width - 3)] + "..." if width > 3 else text[:max(0, width)]


def _state(tokens: list, state: str = "") -> str:
    """The colour codes in force after these tokens."""
    for token in tokens:
        if (token.startswith("\x1b")):
            state = "" if token in ("\x1b[0m", "\x1b[m") else state + token
    return state


def wrap_ansi(text: str, width: int) -> list[str]:
    """Wraps painted text at word boundaries to 'width' visible characters. A colour that is on at a break is closed
    at the end of the line and opened again on the next one."""
    width = max(1, width)
    result = []
    for paragraph in text.split("\n"):
        tokens = re.findall(r"\x1b\[[0-9;?]*[A-Za-z]|.", paragraph, re.S)
        current, visible, state = [], 0, ""

        def emit(head, next_state):
            line = "".join(head)
            result.append(line.rstrip(" ") + ("\x1b[0m" if _state(head, state) else ""))
            return next_state

        for token in tokens:
            if (token.startswith("\x1b")):
                current.append(token)
                continue
            if (visible >= width):
                space = max((i for i, t in enumerate(current) if t == " "), default = -1)
                has_word_before = space > 0 and any(not t.startswith("\x1b") and t != " " for t in current[:space])
                if (token != " " and has_word_before):
                    head, tail = current[:space], current[space + 1:]
                    state = emit(head, _state(current[:space + 1], state))
                else:
                    head, tail = current, []
                    state = emit(head, _state(current, state))
                    if (token == " "):
                        token = None
                current = ([state] if state else []) + tail
                visible = sum(1 for t in tail if not t.startswith("\x1b"))
                if (token is None):
                    continue
            current.append(token)
            visible += 1
        emit(current, state)
    return result or [""]


def frame_chars(unicode: bool) -> tuple:
    """Corner and line characters: box drawing where the terminal can show it, plain ASCII otherwise."""
    return ("┌", "┐", "└", "┘", "─", "│") if unicode else ("+", "+", "+", "+", "-", "|")


def box(lines: list[str], cols: int, rows: int, title: str = "", hint: str = "", unicode: bool = True) -> list[str]:
    """Exactly 'rows' lines of exactly 'cols' visible characters: a frame with the title in the top edge, the hint in
    the bottom edge and 'lines' inside (padded, or cut when there are too many)."""
    top_left, top_right, bottom_left, bottom_right, across, side = frame_chars(unicode)
    inner = cols - 4

    def edge(left, right, label):
        label = f" {clip(label, cols - 8)} " if label else ""
        return left + across + label + across * (cols - 3 - len(label)) + right

    out = [edge(top_left, top_right, title)]
    for line in (lines + [""] * (rows - 2))[:rows - 2]:
        if (visible_len(line) > inner):
            line = clip(ANSI.sub("", line), inner)  # never wider than the box, whatever the content did
        out.append(f"{side} {line}{' ' * (inner - visible_len(line))} {side}")
    out.append(edge(bottom_left, bottom_right, hint))
    return out


def too_small(cols: int, rows: int) -> list[str]:
    message = [clip("Window too small", cols), clip(f"{cols}x{rows}, need {MIN_COLS}x{MIN_ROWS}", cols), clip("Enlarge it to go on", cols)]
    return (message + [""] * rows)[:rows]


def paint_screen(lines: list[str]) -> str:
    """The escape sequence that draws these lines from the top left, each on its own row (no newlines, so the
    window never scrolls)."""
    return "".join(f"\x1b[{number};1H{line}\x1b[K" for number, line in enumerate(lines, 1))


@dataclass
class ChoiceList:
    """A list of options chosen with the arrow keys. Single choice: Enter picks the highlighted one.
    Multiple choice: Space ticks, Enter confirms. 'exclusive' options (like 'all') switch the others off."""
    options: list                       # the labels
    cursor: int = 0
    multi: bool = False
    ticked: set = field(default_factory = set)  # indexes (multiple choice) or the current value (single choice)
    exclusive: set = field(default_factory = set)
    result: str = ""                    # "", "done" or "cancel"
    message: str = ""

    def apply(self, key: str) -> None:
        self.message = ""
        count = len(self.options)
        if (key in ("up", "k", "left")):
            self.cursor = (self.cursor - 1) % count
        elif (key in ("down", "j", "right")):
            self.cursor = (self.cursor + 1) % count
        elif (key in ("esc", "q", "ctrl-c")):
            self.result = "cancel"
        elif (self.multi and key == "space"):
            if (self.cursor in self.ticked):
                self.ticked.discard(self.cursor)
            else:
                self.ticked = ({self.cursor} if self.cursor in self.exclusive else (self.ticked - self.exclusive) | {self.cursor})
        elif (key == "enter" or (key == "space" and not self.multi)):
            if (self.multi and not self.ticked):
                self.message = "Tick at least one option"
            else:
                if (not self.multi):
                    self.ticked = {self.cursor}
                self.result = "done"
        elif (not self.multi and len(key) == 1 and key.isdigit() and 1 <= int(key) <= count):
            self.cursor = int(key) - 1
            self.ticked = {self.cursor}
            self.result = "done"

    def chosen(self) -> list:
        return sorted(self.ticked)

    def lines(self, width: int, ok: str, bad: str, accent) -> list[str]:
        """One line per option: cursor, tick (ticked/current) or cross (multiple choice only), label."""
        mark_width = max(len(ok), len(bad))
        out = []
        for index, label in enumerate(self.options):
            marker = accent(">", "cyan", "bold") if index == self.cursor else " "
            if (self.multi):
                mark = (accent(ok.ljust(mark_width), "green", "bold") if index in self.ticked else accent(bad.ljust(mark_width), "red", "bold"))
            else:
                mark = accent(ok.ljust(mark_width), "green", "bold") if index in self.ticked else " " * mark_width
            out.append(f"{marker} {mark} {clip(label, max(8, width - 3 - mark_width))}")
        return out
