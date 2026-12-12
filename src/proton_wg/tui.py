"""`--config`: the settings menu in the terminal (features, servers, files, certificates, connection).

It is drawn in a box that fills the window and is redrawn when the window is resized. The key handling is a plain
state machine (apply_key) and drawing is built from lines (render, box, compose), so all of it can be tested;
run_config_tui only talks to the real terminal. A tick means on, a cross means off."""

from __future__ import annotations

import shutil
import sys
import textwrap
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable

from proton_wg.auth.session import proton_store_path
from proton_wg.errors import UserError
from proton_wg.net.proxy import redact_proxy, validate_proxy_url
from proton_wg.prefs import Prefs, prefs_path
from proton_wg.screen import MIN_COLS, MIN_ROWS, ChoiceList, box, clip, paint_screen, too_small
from proton_wg.servers.selection import parse_country_codes
from proton_wg.ui import ui

NETSHIELD_OPTIONS = ((0, "off"), (1, "block malware"), (2, "block malware, ads and trackers"))
TYPE_OPTIONS = (("normal", "normal: standard servers"),
                ("secure-core", "secure-core: routed through a privacy-friendly country first"),
                ("tor", "tor: Tor over VPN"),
                ("p2p", "p2p: servers that allow file sharing"),
                ("streaming", "streaming: servers for streaming services"),
                ("ipv6", "ipv6: servers with IPv6"),
                ("all", "all: every type"))
PRUNE_OPTIONS = (("ask", "ask me at the end"),
                 ("always", "revoke the certificate and delete the config"),
                 ("never", "keep the config (its name starts with xx-)"))


def int_between(low: int, high: int, what: str) -> Callable[[str], int]:
    def parse(text: str) -> int:
        try:
            number = int(text.strip())
        except ValueError:
            raise ValueError(f"{what}: enter a whole number") from None
        if (not low <= number <= high):
            raise ValueError(f"{what}: enter a number from {low} to {high}")
        return number
    return parse


def parse_limit_text(text: str) -> int:
    if (text.strip().lower() in ("all", "-1", "none", "unlimited")):
        return -1
    return int_between(0, 100000, "servers")(text)


def parse_countries_text(text: str) -> str:
    try:
        return " ".join(parse_country_codes([text]) or [])
    except ValueError as e:
        raise ValueError(str(e)) from None


def parse_proxy_text(text: str) -> str:
    text = text.strip()
    if (text):
        validate_proxy_url(text)
    return text


def parse_folder_text(text: str) -> str:
    if (not text.strip()):
        raise ValueError("the output folder cannot be empty")
    return text.strip()


def parse_prefix_text(text: str) -> str:
    if ("/" in text or "\\" in text):
        raise ValueError("the prefix is part of a file name, it cannot contain / or \\")
    return text.strip()


@dataclass(frozen = True)
class Row:
    key: str
    label: str
    kind: str                      # toggle, choice (pick one of the options), multi (tick several) or text
    section: str
    options: tuple = ()            # for choice and multi: (value, label) pairs, all shown in the picker
    parse: Callable | None = None  # for text: string -> value (raises ValueError)
    show: Callable | None = None   # how a value is displayed
    note: str = ""
    icon: tuple = ("", "")         # (unicode, ascii) symbol in place of the tick for rows that are not a checkbox
    exclusive: tuple = ()          # for multi: values that switch the others off (ie "all")


def _limit_show(value):
    return "all" if value == -1 else str(value)


ROWS = [
    Row("netshield", "NetShield", "choice", "Special server features", NETSHIELD_OPTIONS, icon = ("◈", "S")),
    Row("moderate_nat", "Moderate NAT", "toggle", "Special server features"),
    Row("port_forwarding", "NAT-PMP (port forwarding)", "toggle", "Special server features"),
    Row("safe_mode", "Non-standard ports (safe mode)", "toggle", "Special server features"),
    Row("accelerator", "VPN Accelerator", "toggle", "Special server features"),

    Row("limit", "Servers to generate (-i)", "text", "Servers", parse = parse_limit_text, show = _limit_show, icon = ("#", "#"),
        note = "a number, or 'all'. The best scored come first. 15 keeps you clear of Proton's rate limits"),
    Row("server_types", "Server types (-T)", "multi", "Servers", TYPE_OPTIONS, icon = ("≡", "T"), exclusive = ("all",)),
    Row("countries", "Countries (-C)", "text", "Servers", parse = parse_countries_text, icon = ("⚑", "C"),
        show = lambda v: v or "all countries", note = "two letter codes, ie NL SE US. Empty = all"),
    Row("threshold", "Maximum server load (-j)", "text", "Servers", parse = int_between(1, 100, "load"), show = lambda v: f"{v}%", icon = ("%", "%")),
    Row("ping", "Test reachability and score servers", "toggle", "Servers"),
    Row("udp_ping", "Test WireGuard ports with a handshake", "toggle", "Servers"),

    Row("dir", "Output folder (-d)", "text", "Files", parse = parse_folder_text, show = str, icon = ("⌂", "D")),
    Row("prefix", "File name prefix (-r)", "text", "Files", parse = parse_prefix_text, show = lambda v: v or "none", icon = ("✎", "N")),
    Row("port_files", "One file per WireGuard port", "toggle", "Files"),

    Row("renew_days", "Renew certificates expiring within", "text", "Certificates", parse = int_between(0, 3650, "days"),
        show = lambda v: f"{v} days", icon = ("↻", "R")),
    Row("prune", "Old configs (server left the list)", "choice", "Certificates", PRUNE_OPTIONS, icon = ("✂", "P"),
        note = "A server leaves the list when it is no longer among the best. Revoking frees a certificate slot"),
    Row("replace_lost", "Replace certificates whose config is lost", "toggle", "Certificates",
        note = "Proton shows a private key only once, so a lost config cannot be rebuilt. On: revoke the old certificate and issue a new one. This stops any other device that uses the old one"),
    Row("cert_limit", "Certificates your account may hold", "text", "Certificates", parse = int_between(0, 100000, "certificates"),
        show = lambda v: "auto (from your plan)" if v == 0 else str(v), icon = ("≤", "L"), note = "0 = assume from your plan"),

    Row("remember", "Keep the login in Proton's store", "toggle", "Connection"),
    Row("proxy", "Proxy for Proton API calls", "text", "Connection", parse = parse_proxy_text, icon = ("⇄", "@"),
        show = lambda v: redact_proxy(v) if v else "none", note = "ie http://user:pass@host:8080. Empty = none (a system HTTPS_PROXY is then used)"),
]


@dataclass
class TuiState:
    prefs: Prefs
    cursor: int = 0
    editing: bool = False
    buffer: str = ""
    message: str = ""
    result: str = ""  # "", "save" or "quit"
    picker: ChoiceList | None = None  # the list of options while one is being chosen


def _raw_text(row: Row, value) -> str:
    return _limit_show(value) if row.key == "limit" else ("" if value in ("", None) else str(value))


def _values(row: Row) -> list:
    return [value for value, _ in row.options]


def _open_picker(state: TuiState, row: Row) -> None:
    value = getattr(state.prefs, row.key)
    values = _values(row)
    labels = [label for _, label in row.options]
    if (row.kind == "multi"):
        current = {item.strip() for item in str(value).split(",") if item.strip()}
        exclusive = {values.index(item) for item in row.exclusive if item in values}
        state.picker = ChoiceList(labels, multi = True, ticked = {i for i, v in enumerate(values) if v in current}, exclusive = exclusive)
    else:
        index = values.index(value) if value in values else 0
        state.picker = ChoiceList(labels, cursor = index, ticked = {index})


def _picker_done(state: TuiState, row: Row) -> None:
    picker = state.picker
    values = _values(row)
    if (picker.result == "done"):
        if (row.kind == "multi"):
            setattr(state.prefs, row.key, ",".join(v for i, v in enumerate(values) if i in picker.ticked))
        else:
            setattr(state.prefs, row.key, values[picker.cursor])
    state.picker = None


def apply_key(state: TuiState, key: str) -> TuiState:
    """Change the state for one key press."""
    state.message = ""
    row = ROWS[state.cursor]
    if (state.picker is not None):
        state.picker.apply(key)
        if (state.picker.result):
            _picker_done(state, row)
        return state
    if (state.editing):
        if (key == "enter"):
            try:
                setattr(state.prefs, row.key, row.parse(state.buffer))
                state.editing = False
            except ValueError as e:
                state.message = str(e)
        elif (key == "esc"):
            state.editing = False
        elif (key == "backspace"):
            state.buffer = state.buffer[:-1]
        elif (key == "ctrl-c"):
            state.result = "quit"
        elif (key == "space"):
            state.buffer += " "
        elif (len(key) == 1 and key.isprintable()):
            state.buffer += key
        return state

    value = getattr(state.prefs, row.key)
    if (key in ("up", "k")):
        state.cursor = (state.cursor - 1) % len(ROWS)
    elif (key in ("down", "j")):
        state.cursor = (state.cursor + 1) % len(ROWS)
    elif (key in ("space", "enter", "right", "left") and row.kind == "toggle"):
        setattr(state.prefs, row.key, not value)
    elif (key in ("space", "enter") and row.kind in ("choice", "multi")):
        _open_picker(state, row)
    elif (key in ("space", "enter") and row.kind == "text"):
        state.editing = True
        state.buffer = _raw_text(row, value)
    elif (key == "r"):
        setattr(state.prefs, row.key, getattr(Prefs(), row.key))  # back to the built-in default
        state.message = f"{row.label}: back to the default"
    elif (key == "s"):
        state.result = "save"
    elif (key in ("q", "esc", "ctrl-c")):
        state.result = "quit"
    return state


def _tilde(path) -> str:
    text, home = str(path), str(Path.home())
    return "~" + text[len(home):] if text.startswith(home) else text


def default_note() -> str:
    return f"Proton credentials are in {_tilde(proton_store_path())}. This app's settings are stored in {_tilde(prefs_path().parent)}."


def _shown(row: Row, value) -> str:
    if (row.kind == "choice"):
        return dict(row.options).get(value, str(value))
    if (row.kind == "multi"):
        return ", ".join(item.strip() for item in str(value).split(",") if item.strip())
    return row.show(value) if row.show else str(value)


def _mark(row: Row, value, width: int) -> str:
    """The symbol in front of a row: a tick or cross for a checkbox, the row's own icon for anything else."""
    if (row.kind == "toggle"):
        symbol = (ui.OK_SYMBOL if value else ui.BAD).ljust(width)
        return ui.paint(symbol, "green", "bold") if value else ui.paint(symbol, "red", "bold")
    return ui.paint((row.icon[0] if ui.unicode else row.icon[1]).ljust(width), "cyan")


def _row_line(state: TuiState, index: int, row: Row, width: int | None = None) -> str:
    marker = ui.paint(">", "cyan", "bold") if index == state.cursor else " "
    value = getattr(state.prefs, row.key)
    mark_width = max(len(ui.OK_SYMBOL), len(ui.BAD), 1)  # 1 with tick and cross, 2 in plain mode (ok / x): labels stay aligned
    avail = None if width is None else max(8, width - (3 + mark_width))  # the line minus "> ✔ "
    head = f"{marker} {_mark(row, value, mark_width)} "
    if (row.kind == "toggle"):
        return head + (row.label if avail is None else clip(row.label, avail))
    if (state.editing and index == state.cursor):
        text = f"{row.label}: {state.buffer}_"
        if (avail is not None and len(text) > avail):
            text = clip(f"{row.label}: ", avail // 2) + "..." + state.buffer[-(avail - avail // 2 - 4):] + "_"
        return head + text
    shown = _shown(row, value)
    plain = f"{row.label}: {shown}"
    if (avail is not None and len(plain) > avail):
        return head + clip(plain, avail)
    dim = shown in ("none", "all countries") or shown.startswith("auto")
    return head + f"{row.label}: {ui.paint(shown, 'dim') if dim else shown}"


def _picker_window(state: TuiState, width: int | None) -> tuple:
    """The settings area while a list of options is open: the row's name and every option."""
    row = ROWS[state.cursor]
    lines = [ui.paint(clip(row.label, width or 200), "cyan", "bold"), ""] + state.picker.lines(width or 200, ui.OK_SYMBOL, ui.BAD, ui.paint)
    note = (state.picker.message or ("Space ticks an option, Enter confirms. 'all' switches the others off." if row.kind == "multi"
                                     else (row.note or "Choose with the arrow keys, Enter selects, Esc cancels.")))
    return lines, note


def render(state: TuiState, height: int | None = None, width: int | None = None) -> list[str]:
    """The inside of the box: the settings (scrolled to keep the highlighted row in view), a 'more' line and a
    two line footer. 'height' is the room for the settings, 'width' the room for one line."""
    row = ROWS[state.cursor]
    more = ""
    if (state.picker is not None):
        body, text = _picker_window(state, width)
        wanted = len(body) if height is None else max(3, height)
        window = (body + [""] * wanted)[:wanted]
    else:
        body, cursor_line, section = [], 0, None
        for index, item in enumerate(ROWS):
            if (item.section != section):
                section = item.section
                body.append(ui.paint(clip(section, width or 200), "cyan", "bold"))
            if (index == state.cursor):
                cursor_line = len(body)
            body.append(_row_line(state, index, item, width))

        wanted = len(body) if height is None else max(3, height)
        shown = min(wanted, len(body))
        start = min(max(0, cursor_line - shown // 2), len(body) - shown)
        window = body[start:start + shown] + [""] * (wanted - shown)  # padded: the footer stays at the bottom of a tall box
        more = ("more above " if start > 0 else "") + ("more below" if start + shown < len(body) else "")
        text = state.message or row.note or default_note()

    # the footer is always two lines, wrapped to the width, so a long note can never push the box around
    editing_error = bool(state.message and state.editing)
    limit = (width - 1) if width else 200
    wrapped = textwrap.wrap(text, limit, break_on_hyphens = False) or [""]
    if (len(wrapped) > 2):
        wrapped = [wrapped[0], clip(" ".join(wrapped[1:]), limit)]
    wrapped += [""] * (2 - len(wrapped))
    colour = "red" if editing_error else "dim"
    return window + [ui.paint(more.strip(), "dim") if more else ""] + [ui.paint(line, colour) if line else "" for line in wrapped]


TITLE = "Proton WireGuard settings"
HINT = "up/down move  space change  r reset  s save  q quit"


def _hint(state: TuiState) -> str:
    if (state.picker is not None):
        return ("up/down move  space tick  Enter confirm  Esc cancel" if state.picker.multi else "up/down move  Enter select  Esc cancel")
    if (state.editing):
        return "type  Enter confirm  Esc cancel"
    return HINT


def compose(state: TuiState, cols: int, rows: int) -> list[str]:
    """The whole screen for a window of cols x rows: always exactly that size."""
    if (cols < MIN_COLS or rows < MIN_ROWS):
        return too_small(cols, rows)
    return box(render(state, rows - 2 - 3, cols - 4), cols, rows, TITLE, _hint(state), ui.unicode)  # 3 = the "more" line and the 2 footer lines


def drive(state: TuiState, get_size, read_key, write) -> TuiState:
    """The loop: redraw when something changed, including when the window size did. 'read_key(timeout)' returns a key
    name or None after the timeout, which is what lets a resize be noticed while nobody presses a key."""
    last_size, dirty = None, True
    while (True):
        size = get_size()
        if (size != last_size):
            write("\x1b[2J")  # the window changed: clear, then draw for the new size
            last_size, dirty = size, True
        if (dirty):
            cols, rows = size
            write(paint_screen(compose(state, cols, rows)))
            dirty = False
        key = read_key(0.1)
        if (key is not None):
            apply_key(state, key)
            dirty = True
            if (state.result):
                return state


def _terminal_size() -> tuple:
    size = shutil.get_terminal_size((80, 24))
    return size.columns, size.lines


def run_config_tui(prefs: Prefs) -> Prefs | None:
    """Show the settings. Returns the new settings, or None when the user quit without saving."""
    if (not (sys.stdin.isatty() and sys.stdout.isatty())):
        raise UserError("--config needs an interactive terminal.", "Edit ~/.config/proton-wg/config.json by hand instead.")
    state = TuiState(prefs = Prefs(**asdict(prefs)))

    def write(text: str) -> None:
        sys.stdout.write(text)
        sys.stdout.flush()

    write("\x1b[?1049h\x1b[?25l")  # a screen of its own (the terminal is as it was afterwards) and no cursor
    try:
        with ui.raw_keys():
            drive(state, _terminal_size, ui.read_key_event, write)
    finally:
        write("\x1b[?25h\x1b[?1049l")
    return state.prefs if state.result == "save" else None
