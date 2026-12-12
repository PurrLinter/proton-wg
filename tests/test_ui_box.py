"""The boxed main screen of the app, driven without a real terminal."""

import re
import sys
import time

import pytest

from proton_wg.screen import ANSI, MIN_COLS, MIN_ROWS, visible_len
from proton_wg.ui import Ui


class Terminal:
    """A fake terminal: remembers what was written, has a size that tests can change, and feeds scripted keys."""

    def __init__(self, cols = 80, rows = 24, keys = ()):
        self.cols, self.rows = cols, rows
        self.writes = []
        self.keys = list(keys)

    def size(self):
        return self.cols, self.rows

    def write(self, text):
        self.writes.append(text)

    def key(self, timeout):
        if (not self.keys):
            raise AssertionError("the program asked for more keys than the test gave")
        return self.keys.pop(0)

    def last_screen(self):
        """The last full screen that was drawn, as plain lines."""
        screen = next(write for write in reversed(self.writes) if "\x1b[1;1H" in write)
        return [ANSI.sub("", part) for part in screen.split("\x1b[K") if part]


@pytest.fixture
def terminal():
    return Terminal()


@pytest.fixture
def ui(terminal):
    instance = Ui()
    instance.live, instance.color = True, True
    instance.FULL, instance.EMPTY, instance.DOT, instance.BAD, instance.OK_SYMBOL = "█", "░", "·", "✘", "✔"
    instance.write, instance.size, instance.key_source = terminal.write, terminal.size, terminal.key
    real_stderr = sys.stderr
    yield instance
    instance.finish()
    sys.stderr = real_stderr


# ---- the box ----

def test_the_box_opens_with_a_screen_of_its_own_and_a_title(ui, terminal):
    assert ui.start_box("Proton VPN WireGuard Config Generator") is True and ui.boxed
    assert "\x1b[?1049h" in terminal.writes[0] and "\x1b[?25l" in terminal.writes[0]
    lines = terminal.last_screen()
    assert len(lines) == 24 and "Proton VPN WireGuard Config Generator" in lines[0] and lines[0][0] == "┌"


@pytest.mark.parametrize("cols,rows", [(44, 12), (80, 24), (120, 50), (200, 60)])
def test_the_screen_is_exactly_the_window_size(ui, terminal, cols, rows):
    terminal.cols, terminal.rows = cols, rows
    ui.start_box("title")
    for number in range(80):
        ui.say(f"servers: line {number} " + "word " * (number % 30))
    bar = ui.progress("generate", 10)
    bar.update(3, "NL-55")
    lines = terminal.last_screen()
    assert len(lines) == rows and {visible_len(line) for line in lines} == {cols}


def test_messages_appear_and_the_newest_stay_visible(ui, terminal):
    ui.start_box("t")
    for number in range(100):
        ui.say(f"servers: message {number}")
    text = "\n".join(terminal.last_screen())
    assert "message 99" in text and "message 0 " not in text and "message 1\n" not in text  # the tail of the log is shown


def test_long_messages_wrap_inside_the_box_and_keep_their_words(ui, terminal):
    ui.start_box("t")
    ui.say("limit: " + " ".join(f"word{i}" for i in range(60)))
    text = " ".join(line[2:-2].strip() for line in terminal.last_screen()[1:-1])
    assert all(f"word{i}" in text for i in range(60))


def test_progress_bar_lives_in_the_status_line_and_closing_it_clears_it(ui, terminal):
    ui.start_box("t")
    bar = ui.progress("generate", 10)
    assert "generate" in terminal.last_screen()[-2] and "0%" in terminal.last_screen()[-2]  # visible at once
    bar.update(4, "NL-1")
    bar.draw(force = True)  # redraws are limited to ~20 a second
    assert "generate" in terminal.last_screen()[-2] and "40%" in terminal.last_screen()[-2]
    bar.close()
    assert "generate" not in "\n".join(terminal.last_screen())


def test_busy_text_shows_in_the_status_line_until_the_next_message(ui, terminal):
    ui.start_box("t")
    ui.busy("Signing in to Proton...")
    assert "Signing in" in terminal.last_screen()[-2]
    ui.say("done: ok")
    assert "Signing in" not in "\n".join(terminal.last_screen())


def test_a_window_that_is_too_small_is_refused_at_the_start(terminal):
    small = Ui()
    small.live = True
    small.write, small.size = terminal.write, lambda: (MIN_COLS - 1, MIN_ROWS)
    assert small.start_box("t") is False and not small.boxed and terminal.writes == []


# ---- resizing ----

def wait_for(condition, seconds = 2.0):
    end = time.monotonic() + seconds
    while (time.monotonic() < end):
        if (condition()):
            return True
        time.sleep(0.02)
    return False


def test_the_box_is_redrawn_when_the_window_is_resized_without_any_output(ui, terminal):
    ui.start_box("t")
    ui.say("servers: hello")
    terminal.writes.clear()
    terminal.cols, terminal.rows = 100, 30  # nothing is printed, nothing is pressed: only the window changes
    assert wait_for(lambda: any("\x1b[2J" in write for write in terminal.writes))
    lines = terminal.last_screen()
    assert len(lines) == 30 and {visible_len(line) for line in lines} == {100}
    assert "hello" in "\n".join(lines)


def test_shrinking_below_the_minimum_shows_a_message_and_growing_recovers(ui, terminal):
    ui.start_box("t")
    ui.say("servers: kept")
    terminal.cols, terminal.rows = 30, 8
    assert wait_for(lambda: "too small" in "\n".join(terminal.last_screen()))
    terminal.cols, terminal.rows = 80, 24
    assert wait_for(lambda: "kept" in "\n".join(terminal.last_screen()))


# ---- leaving the box ----

def test_finish_leaves_the_box_and_prints_the_whole_log(ui, terminal):
    ui.start_box("t")
    for number in range(60):  # far more than fits in the box
        ui.say(f"servers: line {number}")
    terminal.writes.clear()
    ui.finish()
    assert not ui.boxed
    assert terminal.writes[0] == "\x1b[?25h\x1b[?1049l"  # the terminal is given back first
    printed = ANSI.sub("", terminal.writes[1])
    assert printed.count("\n") == 60 and "line 0" in printed and "line 59" in printed  # nothing was lost


def test_finish_twice_is_harmless_and_stderr_is_given_back(ui, terminal):
    original = sys.stderr
    ui.start_box("t")
    assert sys.stderr is not original
    ui.finish()
    ui.finish()
    assert sys.stderr is original


def test_stray_stderr_output_goes_into_the_log_not_onto_the_screen(ui, terminal):
    ui.start_box("t")
    sys.stderr.write("SomeWarning: something odd\n")
    assert "something odd" in "\n".join(terminal.last_screen())


def test_errors_are_shown_and_survive_in_the_final_log(ui, terminal):
    ui.start_box("t")
    ui.error("No response from the proxy server 1.2.3.4:8080.", "Check the proxy.")
    assert "No response from the proxy server" in "\n".join(terminal.last_screen())
    terminal.writes.clear()
    ui.finish()
    printed = ANSI.sub("", "".join(terminal.writes))
    assert "error: No response from the proxy server" in printed and "Check the proxy." in printed


# ---- questions in the box ----

def screens_with(terminal, text):
    return [write for write in terminal.writes if "\x1b[1;1H" in write and text in ANSI.sub("", write)]


def test_confirm_uses_arrow_keys_and_shows_both_answers(ui, terminal):
    terminal.keys = ["down", "enter"]
    ui.start_box("t")
    assert ui.confirm("Revoke them?", default = True) is False
    asked = ANSI.sub("", screens_with(terminal, "Revoke them?")[0])  # the first screen with the question open
    assert "Yes" in asked and "No" in asked
    assert re.search(r"Revoke them\?\s+no", "\n".join(terminal.last_screen()))  # afterwards: one line in the log with the answer


@pytest.mark.parametrize("keys,default,expected", [(["enter"], True, True), (["enter"], False, False), (["y"], False, True),
                                                    (["n"], True, False), (["esc"], True, True), (["esc"], False, False),
                                                    (["up", "enter"], False, True), (["down", "down", "enter"], True, True)])
def test_confirm_answers(ui, terminal, keys, default, expected):
    terminal.keys = list(keys)
    ui.start_box("t")
    assert ui.confirm("Sure?", default = default) is expected


def test_the_default_answer_is_where_the_cursor_starts(ui, terminal):
    terminal.keys = ["esc"]
    ui.start_box("t")
    ui.confirm("Sure?", default = False)
    first = ANSI.sub("", screens_with(terminal, "Sure?")[0])
    assert re.search(r">\s+No", first) and not re.search(r">\s+Yes", first)


def test_choose_shows_all_options_and_returns_the_chosen_index(ui, terminal):
    terminal.keys = ["down", "enter"]  # the cursor starts on the default (Continue), one down is Cancel
    ui.start_box("t")
    options = ["Revoke old ones", "Revoke ALL", "Continue", "Cancel"]
    assert ui.choose("How do you want to make room?", options, default = 2) == 3
    first = ANSI.sub("", screens_with(terminal, "How do you want to make room?")[0])
    assert all(option in first for option in options)


def test_choose_escape_gives_the_default_and_digits_pick_directly(ui, terminal):
    terminal.keys = ["esc", "2"]
    ui.start_box("t")
    assert ui.choose("Pick", ["a", "b", "c"], default = 2) == 2
    assert ui.choose("Pick", ["a", "b", "c"], default = 2) == 1


def test_ask_takes_typed_text_with_backspace(ui, terminal):
    terminal.keys = list("userx") + ["backspace", "enter"]
    ui.start_box("t")
    assert ui.ask("Proton username") == "user"
    assert "Proton username" in "\n".join(terminal.last_screen()) and "user" in "\n".join(terminal.last_screen())


def test_a_secret_is_never_shown_on_screen_or_in_the_final_log(ui, terminal):
    terminal.keys = list("hunter2") + ["enter"]
    ui.start_box("t")
    assert ui.ask("Proton password", secret = True) == "hunter2"
    everything = ANSI.sub("", "".join(terminal.writes))
    assert "hunter2" not in everything and "•" in everything
    terminal.writes.clear()
    ui.finish()
    assert "hunter2" not in "".join(terminal.writes)


def test_ctrl_c_in_a_question_raises_keyboard_interrupt_and_closes_the_question(ui, terminal):
    terminal.keys = ["ctrl-c"]
    ui.start_box("t")
    with pytest.raises(KeyboardInterrupt):
        ui.confirm("Sure?")
    assert ui.prompt is None


def test_a_question_fits_a_small_window(ui, terminal):
    terminal.cols, terminal.rows = 44, 12
    terminal.keys = ["esc"]
    ui.start_box("t")
    for number in range(30):
        ui.say(f"servers: {number}")
    ui.choose("How do you want to make room?", ["one", "two", "three", "four", "five"], default = 0)
    first = screens_with(terminal, "How do you want to make room?")[0]
    lines = [ANSI.sub("", part) for part in first.split("\x1b[K") if part]
    assert len(lines) == 12 and {len(line.split("H", 1)[1]) if "H" in line[:8] else len(line) for line in lines}


def test_the_window_can_be_resized_while_a_question_is_open(ui, terminal):
    state = {"resized": False}

    def key(timeout):
        if (not state["resized"]):
            terminal.cols, terminal.rows = 100, 30
            state["resized"] = True
            assert wait_for(lambda: any("\x1b[2J" in w for w in terminal.writes[-5:]) or terminal.last_screen()[0].count("─") > 60)
            return None
        return "enter"

    ui.key_source = key
    ui.start_box("t")
    assert ui.confirm("Sure?", default = True) is True
    assert len(screens_with(terminal, "Sure?")[-1].split("\x1b[K")) >= 30  # drawn again for the new size, question still there


# ---- plain output (not a terminal, --plain, small window) keeps working as before ----

def test_plain_mode_prints_lines_and_never_touches_the_screen(capsys):
    plain = Ui()
    plain.say("servers: hello")
    plain.ok("done")
    plain.error("bad", "hint")
    out = capsys.readouterr()
    assert "hello" in out.out and "done" in out.out and "error: bad" in out.err and "hint" in out.err
    assert "\x1b" not in out.out + out.err
    assert plain.start_box("t") is False and not plain.boxed


def test_plain_mode_questions_use_the_keyboard_line(monkeypatch):
    plain = Ui()
    monkeypatch.setattr("builtins.input", lambda prompt = "": "2")
    assert plain.choose("Pick", ["a", "b"], default = 0) == 1
    monkeypatch.setattr("builtins.input", lambda prompt = "": "")
    assert plain.confirm("Sure?", default = False) is False
    monkeypatch.setattr("builtins.input", lambda prompt = "": "y")
    assert plain.confirm("Sure?", default = False) is True
