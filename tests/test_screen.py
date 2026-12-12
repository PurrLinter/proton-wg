import pytest

from proton_wg.screen import ANSI, ChoiceList, box, clip, too_small, visible_len, wrap_ansi

RED, GREEN, RESET = "\x1b[31m", "\x1b[32m", "\x1b[0m"


def plain(text):
    return ANSI.sub("", text)


def accent(text, *styles):
    return text


# ---- wrapping ----

@pytest.mark.parametrize("width", [14, 20, 33, 80])
def test_wrap_never_exceeds_the_width_and_keeps_every_word(width):
    text = "Proton refused the certificate request because the account has reached its limit of certificates, revoke some"
    lines = wrap_ansi(text, width)
    assert all(visible_len(line) <= width for line in lines)
    assert " ".join(plain(line) for line in lines).split() == text.split()


def test_wrap_breaks_at_spaces_not_inside_words():
    assert wrap_ansi("aaa bbb ccc", 7) == ["aaa bbb", "ccc"]


def test_wrap_cuts_a_word_that_is_longer_than_the_line():
    lines = wrap_ansi("x" * 25, 10)
    assert [len(line) for line in lines] == [10, 10, 5]


def test_wrap_keeps_a_colour_that_spans_a_break():
    lines = wrap_ansi(f"{RED}one two three four{RESET} five", 10)
    assert lines[0].startswith(RED) and lines[0].endswith(RESET)  # closed at the end of the line ...
    assert lines[1].startswith(RED)  # ... and opened again on the next
    assert all(visible_len(line) <= 10 for line in lines)


def test_wrap_does_not_count_colour_codes_as_width():
    text = f"{GREEN}ok{RESET} " * 6
    assert all(visible_len(line) <= 12 for line in wrap_ansi(text, 12))
    assert len(wrap_ansi(f"{RED}{'a' * 10}{RESET}", 10)) == 1


def test_wrap_keeps_paragraphs_and_empty_text():
    assert wrap_ansi("one\ntwo", 20) == ["one", "two"]
    assert wrap_ansi("", 20) == [""]
    assert wrap_ansi("a\n\nb", 20) == ["a", "", "b"]


def test_clip():
    assert clip("abcdef", 6) == "abcdef" and clip("abcdefg", 6) == "abc..." and clip("abcdef", 2) == "ab"


# ---- the frame ----

@pytest.mark.parametrize("unicode", [True, False])
def test_box_is_exact_in_both_character_sets(unicode):
    lines = box(["hello", "x" * 99], 40, 9, "title", "hint", unicode)
    assert len(lines) == 9 and {visible_len(line) for line in lines} == {40}
    assert "title" in lines[0] and "hint" in lines[-1]
    assert (lines[0][0] in "┌") == unicode


def test_too_small_message_fits():
    lines = too_small(20, 6)
    assert len(lines) == 6 and all(len(line) <= 20 for line in lines) and "too small" in lines[0]


# ---- the arrow-key choice list ----

def lines_of(choices):
    return [plain(line) for line in choices.lines(40, "✔", "✘", accent)]


def test_single_choice_moves_with_arrows_and_selects_with_enter():
    choices = ChoiceList(["a", "b", "c"])
    for key in ("down", "down", "enter"):
        choices.apply(key)
    assert choices.result == "done" and choices.cursor == 2 and choices.chosen() == [2]


def test_arrows_wrap_around_and_vim_keys_work():
    choices = ChoiceList(["a", "b"])
    choices.apply("up")
    assert choices.cursor == 1
    choices.apply("j")
    assert choices.cursor == 0


def test_escape_cancels():
    choices = ChoiceList(["a", "b"])
    choices.apply("down")
    choices.apply("esc")
    assert choices.result == "cancel"


def test_number_keys_pick_directly_in_single_choice():
    choices = ChoiceList(["a", "b", "c"])
    choices.apply("2")
    assert choices.result == "done" and choices.cursor == 1
    other = ChoiceList(["a", "b"])
    other.apply("7")  # no such option: ignored
    assert other.result == ""


def test_every_option_is_listed_with_cursor_and_current_value_marked():
    choices = ChoiceList(["a", "b", "c"], cursor = 1, ticked = {2})
    rows = lines_of(choices)
    assert len(rows) == 3
    assert rows[1].startswith("> ") and "b" in rows[1]
    assert "✔" in rows[2] and "✔" not in rows[0]


def test_multiple_choice_ticks_with_space_and_confirms_with_enter():
    choices = ChoiceList(["a", "b", "c"], multi = True)
    choices.apply("space")
    choices.apply("down")
    choices.apply("down")
    choices.apply("space")
    assert choices.result == "" and choices.ticked == {0, 2}
    choices.apply("enter")
    assert choices.result == "done" and choices.chosen() == [0, 2]


def test_multiple_choice_shows_a_tick_or_a_cross_for_every_option():
    rows = lines_of(ChoiceList(["a", "b"], multi = True, ticked = {0}))
    assert "✔" in rows[0] and "✘" in rows[1]


def test_multiple_choice_needs_at_least_one_and_exclusive_options_switch_others_off():
    choices = ChoiceList(["a", "b", "all"], multi = True, exclusive = {2})
    choices.apply("enter")
    assert choices.result == "" and "at least one" in choices.message.lower()
    choices.apply("space")
    choices.apply("down")
    choices.apply("down")
    choices.apply("space")
    assert choices.ticked == {2}
    choices.apply("up")
    choices.apply("space")
    assert choices.ticked == {1}
