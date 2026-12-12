import json
import os
import stat

import pytest

from proton_wg.prefs import Prefs, load_prefs, prefs_path, save_prefs
from proton_wg.screen import MIN_COLS, MIN_ROWS, box, visible_len
from proton_wg.tui import HINT, ROWS, TITLE, TuiState, apply_key, compose, default_note, drive, render


def row(key):
    return next(index for index, item in enumerate(ROWS) if item.key == key)


def press(state, *keys):
    for key in keys:
        apply_key(state, key)
    return state


def at(key, **prefs):
    return TuiState(Prefs(**prefs), cursor = row(key))


def type_text(state, text):
    state.buffer = ""
    for char in text:
        apply_key(state, char)
    apply_key(state, "enter")


# ---- the settings file ----

def test_prefs_live_in_proton_wg_config_dir_not_the_proton_store(tmp_path):
    assert prefs_path() == tmp_path / "xdg" / "proton-wg" / "config.json"


def test_prefs_round_trip_and_file_is_private():
    wanted = Prefs(netshield = 2, moderate_nat = True, accelerator = False, proxy = "http://u:p@h:1", limit = 40,
                   server_types = "tor", countries = "NL SE", threshold = 80, ping = False, dir = "out", prefix = "p",
                   port_files = True, renew_days = 14, prune = "never", replace_lost = True, cert_limit = 25, remember = False)
    save_prefs(wanted)
    assert load_prefs() == wanted
    if (os.name != "nt"):
        assert stat.S_IMODE(prefs_path().stat().st_mode) == 0o600


def test_defaults_are_the_documented_ones():
    prefs = Prefs()
    assert (prefs.limit, prefs.server_types, prefs.dir, prefs.renew_days, prefs.prune, prefs.replace_lost, prefs.remember) == \
           (15, "normal", "configs", 7, "ask", False, True)


def test_missing_and_corrupt_prefs_give_defaults():
    assert load_prefs() == Prefs()
    prefs_path().parent.mkdir(parents = True)
    prefs_path().write_text("{not json")
    assert load_prefs() == Prefs()


@pytest.mark.parametrize("name,bad", [("netshield", 7), ("moderate_nat", "yes"), ("proxy", 5), ("limit", "ten"), ("limit", -5),
                                       ("threshold", 0), ("renew_days", -1), ("prune", "sometimes"), ("remember", 1), ("limit", True)])
def test_invalid_saved_values_are_ignored_one_by_one(name, bad):
    prefs_path().parent.mkdir(parents = True)
    prefs_path().write_text(json.dumps({name: bad, "safe_mode": True}))
    loaded = load_prefs()
    assert getattr(loaded, name) == getattr(Prefs(), name) and loaded.safe_mode is True


def test_all_means_minus_one_is_a_valid_saved_limit():
    prefs_path().parent.mkdir(parents = True)
    prefs_path().write_text(json.dumps({"limit": -1}))
    assert load_prefs().limit == -1


# ---- the menu ----

def test_toggle_flips_and_marks_are_ticks_and_crosses():
    state = at("moderate_nat")
    press(state, "space")
    assert state.prefs.moderate_nat is True
    press(state, "enter")
    assert state.prefs.moderate_nat is False


def test_tick_for_on_and_cross_for_off_in_the_screen():
    from proton_wg.ui import ui
    lines = render(at("moderate_nat", moderate_nat = True, accelerator = False), height = 40)
    on = next(line for line in lines if "Moderate NAT" in line)
    off = next(line for line in lines if "VPN Accelerator" in line)
    assert ui.OK_SYMBOL in on and ui.BAD not in on
    assert ui.BAD in off and ui.OK_SYMBOL not in off


def test_choosing_netshield_shows_all_options_and_selects_one():
    state = at("netshield")
    press(state, "enter")
    assert state.picker is not None and state.picker.options == ["off", "block malware", "block malware, ads and trackers"]
    text = "\n".join(render(state, height = 12, width = 60))
    assert all(option in text for option in state.picker.options)  # every option is on screen
    press(state, "down", "down", "enter")
    assert state.prefs.netshield == 2 and state.picker is None


def test_the_picker_opens_on_the_current_value_and_marks_it():
    state = at("netshield", netshield = 1)
    press(state, "space")
    assert state.picker.cursor == 1 and state.picker.ticked == {1}
    from proton_wg.ui import ui
    lines = render(state, height = 12, width = 60)
    assert any(ui.OK_SYMBOL in line and "block malware" in line and "ads" not in line for line in lines)


def test_escape_closes_the_picker_without_changing_anything():
    state = at("netshield", netshield = 1)
    press(state, "enter", "down", "esc")
    assert state.picker is None and state.prefs.netshield == 1 and state.result == ""


def test_old_config_handling_is_a_picker_with_clear_wording():
    row_ = ROWS[row("prune")]
    assert row_.label == "Old configs (server left the list)"
    state = at("prune")
    press(state, "enter")
    assert state.picker.options == ["ask me at the end", "revoke the certificate and delete the config", "keep the config (its name starts with xx-)"]
    press(state, "down", "down", "enter")
    assert state.prefs.prune == "never"
    assert "keep the config" in "\n".join(render(state, height = 12, width = 70))
    assert "never" not in "\n".join(render(state, height = 12, width = 70)).replace("never mind", "")


def test_server_types_are_a_multiple_choice_list_with_every_type():
    state = at("server_types")
    press(state, "enter")
    assert state.picker.multi and [o.split(":")[0] for o in state.picker.options] == ["normal", "secure-core", "tor", "p2p", "streaming", "ipv6", "all"]
    assert state.picker.ticked == {0}  # normal is the current value
    press(state, "down", "down", "space")  # tick tor as well
    press(state, "enter")
    assert state.prefs.server_types == "normal,tor"
    assert "normal, tor" in "\n".join(render(state, height = 30, width = 70))


def test_ticking_all_switches_the_others_off_and_ticking_another_switches_all_off():
    state = at("server_types", server_types = "normal,tor")
    press(state, "enter", *["down"] * 6, "space", "enter")
    assert state.prefs.server_types == "all"
    press(state, "enter", "up", "up", "space", "enter")  # tick ipv6 while all is ticked
    assert state.prefs.server_types == "ipv6"


def test_at_least_one_type_must_stay_ticked():
    state = at("server_types")
    press(state, "enter", "space", "enter")  # untick normal, try to confirm
    assert state.picker is not None and "at least one" in state.picker.message.lower()
    assert state.prefs.server_types == "normal"


def test_picker_fits_the_box_at_small_sizes():
    for cols, rows in [(44, 12), (60, 16), (100, 40)]:
        for key in ("netshield", "server_types", "prune"):
            state = at(key)
            press(state, "enter")
            lines = compose(state, cols, rows)
            assert len(lines) == rows and {visible_len(line) for line in lines} == {cols}


def test_footer_names_the_proton_and_app_config_folders():
    note = default_note()
    assert note.startswith("Proton credentials are in ") and "This app's settings are stored in " in note
    assert "tokens" not in note
    from proton_wg.auth.session import proton_store_path
    from proton_wg.prefs import prefs_path
    assert str(proton_store_path()).replace(str(__import__("pathlib").Path.home()), "~") in note
    assert str(prefs_path().parent).replace(str(__import__("pathlib").Path.home()), "~") in note
    shown = "\n".join(ANSI_RE.sub("", line) for line in render(at("netshield"), height = 30, width = 200))
    assert default_note() in shown  # it is what the footer says when a row has no note of its own


def test_rows_without_a_checkbox_have_an_icon_instead():
    from proton_wg.ui import ui
    lines = render(TuiState(Prefs()), height = 40, width = 80)
    for item in ROWS:
        line = next(line for line in lines if item.label in line)
        plain = ANSI_RE.sub("", line)
        if (item.kind == "toggle"):
            assert ui.OK_SYMBOL in plain or ui.BAD in plain
        else:
            icon = item.icon[0] if ui.unicode else item.icon[1]
            assert icon, f"{item.key} needs an icon"
            assert ui.OK_SYMBOL not in plain.split(item.label)[0] and ui.BAD not in plain.split(item.label)[0]
            assert icon in plain.split(item.label)[0]


def test_icons_fall_back_to_ascii_letters_in_plain_terminals(monkeypatch):
    from proton_wg.ui import ui
    monkeypatch.setattr(ui, "OK_SYMBOL", "ok")
    monkeypatch.setattr(ui, "BAD", "x")
    for line in compose(TuiState(Prefs()), 80, 40):
        assert all(ord(ch) < 128 for ch in ANSI_RE.sub("", line))


def test_icons_are_single_width_characters_so_the_box_lines_up():
    wcwidth = pytest.importorskip("wcwidth")
    for item in ROWS:
        if (item.kind != "toggle"):
            assert wcwidth.wcswidth(item.icon[0]) == 1, item.key
            assert len(item.icon[1]) == 1, item.key


def test_labels_stay_aligned_with_icons_and_ticks():
    from proton_wg.ui import ui
    plain = [ANSI_RE.sub("", line) for line in render(TuiState(Prefs()), height = 40, width = 80)]
    columns = {line.index(item.label) for item in ROWS for line in plain if item.label in line}
    assert len(columns) == 1  # every label starts in the same column


def test_default_limit_can_be_edited_to_a_number_or_all():
    state = at("limit")
    press(state, "enter")
    assert state.editing and state.buffer == "15"
    type_text(state, "40")
    assert state.prefs.limit == 40 and not state.editing
    press(state, "enter")
    type_text(state, "all")
    assert state.prefs.limit == -1
    assert "all" in "\n".join(render(state, height = 40))
    press(state, "enter")
    assert state.buffer == "all"


@pytest.mark.parametrize("key,text", [("limit", "lots"), ("limit", "-3"), ("threshold", "0"), ("threshold", "101"), ("renew_days", "x"),
                                       ("countries", "nld"), ("proxy", "socks5://h:1"), ("dir", "  "), ("prefix", "a/b")])
def test_bad_input_is_refused_with_a_message_and_keeps_editing(key, text):
    state = at(key)
    press(state, "enter")
    type_text(state, text)
    assert state.editing and state.message


def test_countries_are_normalised():
    state = at("countries")
    press(state, "enter")
    type_text(state, "nl, se")
    assert state.prefs.countries == "NL SE"
    press(state, "enter")
    type_text(state, "")
    assert state.prefs.countries == ""


def test_proxy_text_input_with_validation():
    state = at("proxy")
    press(state, "enter")
    type_text(state, "bad")
    assert state.editing and state.message
    type_text(state, "http://proxy:8080")
    assert not state.editing and state.prefs.proxy == "http://proxy:8080"


def test_proxy_can_be_cleared_and_escape_cancels_editing():
    state = at("proxy", proxy = "http://old:1")
    press(state, "enter", "esc")
    assert state.prefs.proxy == "http://old:1"
    press(state, "enter")
    type_text(state, "")
    assert state.prefs.proxy == ""


def test_empty_proxy_shows_none_and_a_proxy_shows_its_address():
    empty = "\n".join(render(at("proxy"), height = 40))
    assert "Proxy for Proton API calls: " in empty and "none" in empty
    assert "only HTTPS_PROXY" not in empty.split("Proxy for Proton API calls")[1].splitlines()[0]
    filled = "\n".join(render(at("proxy", proxy = "http://user:secret@proxy:8080"), height = 40))
    assert "secret" not in filled and "proxy:8080" in filled


def test_reset_puts_the_default_back():
    state = at("limit", limit = 99, dir = "elsewhere")
    press(state, "r")
    assert state.prefs.limit == 15 and state.prefs.dir == "elsewhere"
    assert "default" in state.message


def test_save_and_quit():
    assert press(TuiState(Prefs()), "s").result == "save"
    assert press(TuiState(Prefs()), "q").result == "quit"


def test_cursor_wraps_and_every_row_can_be_reached():
    state = TuiState(Prefs())
    for _ in ROWS:
        press(state, "down")
    assert state.cursor == 0
    press(state, "up")
    assert state.cursor == len(ROWS) - 1


def test_long_menu_scrolls_to_keep_the_cursor_visible():
    last = at("proxy")
    lines = render(last, height = 8)
    assert any("Proxy for Proton API calls" in line for line in lines)
    assert len(lines) == len(render(at("netshield"), height = 8))  # the frame keeps its height while scrolling
    assert any("more above" in line for line in lines)


def test_the_menu_has_the_settings_of_a_standard_menu():
    keys = {item.key for item in ROWS}
    assert keys == set(vars(Prefs()))  # every saved setting is in the menu, and nothing else


def test_no_line_is_wider_than_the_terminal_so_the_redraw_cannot_drift():
    import re
    for key in ("replace_lost", "proxy", "limit", "netshield"):
        state = at(key, proxy = "http://user:averylongpassword@a-very-long-host-name.example.com:8080/with/a/path")
        state.cursor = row(key)
        for editing in (False, True):
            state.editing = editing
            state.buffer = "x" * 200
            for line in render(state, height = 10, width = 60):
                assert len(re.sub(r"\x1b\[[0-9;]*m", "", line)) <= 60, line


def test_the_footer_is_always_two_lines_so_the_frame_height_is_constant():
    heights = {len(render(at(key), height = 10, width = 60)) for key in ("replace_lost", "netshield", "proxy", "limit")}
    assert len(heights) == 1


# ---- the box ----

ANSI_RE = __import__("re").compile(r"\x1b\[[0-9;?]*[A-Za-z]")
SIZES = [(44, 12), (50, 14), (80, 24), (100, 30), (120, 50), (200, 60), (60, 100)]


@pytest.mark.parametrize("cols,rows", SIZES)
def test_the_box_is_exactly_the_size_of_the_window(cols, rows):
    for key in ("netshield", "replace_lost", "proxy", "limit"):
        lines = compose(at(key, proxy = "http://user:pw@a-long-host.example.com:8080"), cols, rows)
        assert len(lines) == rows
        assert {visible_len(line) for line in lines} == {cols}


@pytest.mark.parametrize("cols,rows", SIZES)
def test_the_box_has_borders_title_and_hint(cols, rows):
    lines = [ANSI_RE.sub("", line) for line in compose(TuiState(Prefs()), cols, rows)]
    assert lines[0][0] in "┌+" and lines[0][-1] in "┐+" and TITLE in lines[0]
    assert lines[-1][0] in "└+" and lines[-1][-1] in "┘+" and HINT[:20] in lines[-1]
    assert all(line[0] in "│|" and line[-1] in "│|" for line in lines[1:-1])


def test_the_box_falls_back_to_ascii(monkeypatch):
    from proton_wg.ui import ui
    monkeypatch.setattr(ui, "OK_SYMBOL", "ok")
    monkeypatch.setattr(ui, "BAD", "x")
    lines = [ANSI_RE.sub("", line) for line in compose(TuiState(Prefs()), 60, 20)]
    assert lines[0].startswith("+-") and lines[0].endswith("-+") and lines[1].startswith("| ")
    assert not any(ch in "".join(lines) for ch in "┌┐└┘─│✔✘")
    assert {len(line) for line in lines} == {60}


@pytest.mark.parametrize("cols,rows", [(44, 12), (60, 14), (80, 24)])
def test_every_row_can_be_reached_and_stays_visible_in_any_window_size(cols, rows):
    for index, item in enumerate(ROWS):
        state = TuiState(Prefs(), cursor = index)
        text = "\n".join(ANSI_RE.sub("", line) for line in compose(state, cols, rows))
        assert item.label[:20] in text, f"{item.label} is not visible at {cols}x{rows}"


def test_a_tall_window_shows_everything_with_the_footer_at_the_bottom():
    lines = [ANSI_RE.sub("", line) for line in compose(at("replace_lost"), 100, 60)]
    assert "more above" not in "\n".join(lines) and "more below" not in "\n".join(lines)
    assert "Proton shows a private key only once" in lines[-3] + lines[-4]


def test_a_window_that_is_too_small_says_so_instead_of_breaking():
    lines = compose(TuiState(Prefs()), MIN_COLS - 1, MIN_ROWS)
    assert len(lines) == MIN_ROWS and "too small" in lines[0] and all(visible_len(line) <= MIN_COLS - 1 for line in lines)
    assert len(compose(TuiState(Prefs()), 80, 5)) == 5


def test_box_cuts_content_that_is_too_wide_or_too_long():
    lines = box(["x" * 500] + ["y"] * 100, 30, 8, "t", "h")
    assert len(lines) == 8 and {visible_len(line) for line in lines} == {30}


# ---- redrawing on resize ----

class FakeTerminal:
    """A terminal whose size and key presses are scripted. Each read_key call is one tick of the loop."""

    def __init__(self, ticks):
        self.ticks = list(ticks)  # (size, key or None)
        self.size = (80, 24)
        self.writes = []

    def get_size(self):
        return self.size

    def read_key(self, timeout):
        size, key = self.ticks.pop(0)
        self.size = size
        return key

    def write(self, text):
        self.writes.append(text)

    def screens(self):
        """Every drawn screen as a list of lines (the writes that hold the box)."""
        return [write for write in self.writes if "\x1b[1;1H" in write]


def test_the_box_is_redrawn_for_the_new_size_when_the_window_is_resized_without_any_key():
    terminal = FakeTerminal([((80, 24), None), ((100, 30), None), ((100, 30), None), ((60, 16), None), ((60, 16), "q")])
    drive(TuiState(Prefs()), terminal.get_size, terminal.read_key, terminal.write)
    screens = terminal.screens()
    heights = [len(ANSI_RE.findall(screen)) and screen.count("\x1b[K") for screen in screens]
    assert heights == [24, 30, 16]  # drawn at 80x24, redrawn at 100x30 and at 60x16; nothing drawn while the size was steady
    assert terminal.writes.count("\x1b[2J") == 3  # cleared once per size


def screen_lines(screen):
    """The lines of one drawn screen, without the cursor-position and colour codes."""
    positioned = [part for part in screen.split("\x1b[K") if part]
    return [ANSI_RE.sub("", part) for part in positioned]


def test_each_screen_fits_its_window():
    terminal = FakeTerminal([((80, 24), None), ((50, 14), None), ((50, 14), "q")])
    drive(TuiState(Prefs()), terminal.get_size, terminal.read_key, terminal.write)
    screens = terminal.screens()
    assert len(screens) == 2
    for screen, (cols, rows) in zip(screens, [(80, 24), (50, 14)]):
        rendered = screen_lines(screen)
        assert len(rendered) == rows
        assert {len(line) for line in rendered} == {cols}


def test_nothing_is_redrawn_while_idle_and_keys_redraw():
    terminal = FakeTerminal([((80, 24), None), ((80, 24), None), ((80, 24), None), ((80, 24), "down"), ((80, 24), None), ((80, 24), "s")])
    state = drive(TuiState(Prefs()), terminal.get_size, terminal.read_key, terminal.write)
    assert len(terminal.screens()) == 2  # the first draw and the one after the key
    assert state.cursor == 1 and state.result == "save"


def test_the_loop_edits_settings_through_the_box():
    keys = ["down", "space", "down", "space", "s"]  # moderate NAT and NAT-PMP on
    terminal = FakeTerminal([((80, 24), key) for key in keys])
    state = drive(TuiState(Prefs()), terminal.get_size, terminal.read_key, terminal.write)
    assert state.prefs.moderate_nat and state.prefs.port_forwarding and state.result == "save"


def test_shrinking_below_the_minimum_and_growing_again_recovers():
    terminal = FakeTerminal([((80, 24), None), ((30, 8), None), ((80, 24), None), ((80, 24), "q")])
    drive(TuiState(Prefs()), terminal.get_size, terminal.read_key, terminal.write)
    screens = terminal.screens()
    assert len(screens) == 3
    assert "too small" in "\n".join(screen_lines(screens[1]))
    assert TITLE in "\n".join(screen_lines(screens[2]))
