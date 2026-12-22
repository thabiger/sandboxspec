from __future__ import annotations

import io
import os
import sys
from contextlib import contextmanager

import pytest

from sandboxspec.domain.errors import Cancelled
from sandboxspec.entrypoints import tui
from sandboxspec.entrypoints import tui as entrypoint_tui


@contextmanager
def _keys(values: list[str]):
    remaining = iter(values)
    yield lambda: next(remaining, "cancel")


def _patch_session(monkeypatch, values: list[str]) -> None:
    monkeypatch.setattr(entrypoint_tui, "_raw_session", lambda: _keys(values))


def test_select_one_navigates_wraps_and_returns_value(monkeypatch, capsys) -> None:
    options = [
        tui.Option("a", "a", description="first"),
        tui.Option("b", "b", description="second"),
        tui.Option("c", "c", description="third"),
    ]
    _patch_session(monkeypatch, ["down", "down", "up", "enter"])
    assert tui.select_one("Pick one", options, default="b") == "c"
    captured = capsys.readouterr()
    assert "? Pick one: c" in captured.out


def test_select_one_skips_disabled_and_cancels(monkeypatch, capsys) -> None:
    options = [
        tui.Option("bad", "bad", description="invalid", disabled=True),
        tui.Option("good", "good"),
    ]
    _patch_session(monkeypatch, ["enter"])
    assert tui.select_one("Pick one", options, default="bad") == "good"

    _patch_session(monkeypatch, ["q"])
    with pytest.raises(Cancelled, match="interactive selection cancelled"):
        tui.select_one("Pick one", options)
    assert "? Pick one: cancelled" in capsys.readouterr().out


def test_select_one_rejects_empty_selection(monkeypatch) -> None:
    _patch_session(monkeypatch, ["enter"])
    with pytest.raises(ValueError, match="at least one enabled option"):
        tui.select_one("Pick one", [tui.Option("bad", "bad", disabled=True)])


def test_select_many_toggles_keeps_locked_and_appends_new(monkeypatch, capsys) -> None:
    options = [
        tui.Option("base", "base"),
        tui.Option("git", "git"),
        tui.Option("docker", "docker"),
        tui.Option("local-llm", "local-llm", locked=True),
        tui.Option("local-only", "local-only", locked=True),
    ]
    _patch_session(monkeypatch, ["space", "down", "down", "space", "down", "space", "enter"])
    result = tui.select_many(
        "Select profiles",
        options,
        selected=["base", "git", "local-llm", "local-only"],
        locked=["local-llm", "local-only"],
    )
    assert result == ["git", "local-llm", "local-only", "docker"]
    output = capsys.readouterr().out
    assert "local-llm is mandatory and stays selected" in output
    assert "? Select profiles: git, local-llm, local-only, docker" in output


def test_select_many_skips_disabled_and_cancels(monkeypatch) -> None:
    options = [
        tui.Option("bad", "bad", disabled=True),
        tui.Option("good", "good"),
    ]
    _patch_session(monkeypatch, ["down", "space", "enter"])
    assert tui.select_many("Pick any", options) == ["good"]

    _patch_session(monkeypatch, ["k"])
    with pytest.raises(Cancelled, match="interactive selection cancelled"):
        tui.select_many("Pick any", options)


def test_read_key_decodes_sequences_and_controls() -> None:
    cases = [
        (b"\x1b[A", "up"),
        (b"\x1bOA", "up"),
        (b"\x1b[B", "down"),
        (b"\x1bOB", "down"),
        (b"\x1b", "cancel"),
        (b"\r", "enter"),
        (b"\n", "enter"),
        (b" ", "space"),
        (b"j", "down"),
        (b"k", "up"),
        (b"q", "cancel"),
        (b"\x03", "cancel"),
        (b"\x04", "cancel"),
        (b"x", "other"),
    ]
    for raw, expected in cases:
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, raw)
            assert tui._read_key(read_fd) == expected, raw
        finally:
            os.close(read_fd)
            os.close(write_fd)


def test_read_key_leaves_pending_keys_buffered() -> None:
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, b"\x1b[B\r")
        assert tui._read_key(read_fd) == "down"
        assert tui._read_key(read_fd) == "enter"
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_raw_session_restores_terminal_on_error(monkeypatch) -> None:
    original = ["original"]
    restored: list[tuple[int, int, object]] = []
    input_fd = 7

    class FakeInput:
        def fileno(self) -> int:
            return input_fd

    buffer = io.StringIO()

    class FakeOutput:
        encoding = "utf-8"

        def write(self, text: str) -> int:
            return buffer.write(text)

        def flush(self) -> None:
            buffer.flush()

        def getvalue(self) -> str:
            return buffer.getvalue()

    output = FakeOutput()

    monkeypatch.setattr(sys, "stdin", FakeInput())
    monkeypatch.setattr(sys, "stdout", output)
    monkeypatch.setattr(tui.termios, "tcgetattr", lambda fd: original)
    monkeypatch.setattr(
        tui.termios, "tcsetattr", lambda fd, when, attrs: restored.append((fd, when, attrs))
    )
    raw_calls: list[int] = []
    monkeypatch.setattr(tui.tty, "setcbreak", raw_calls.append)

    with pytest.raises(RuntimeError, match="render failed"), tui._raw_session():
        raise RuntimeError("render failed")

    assert raw_calls == [input_fd]
    assert restored == [(input_fd, tui.termios.TCSADRAIN, original)]
    text = output.getvalue()
    assert tui._HIDE_CURSOR in text
    assert tui._SHOW_CURSOR in text
    assert text.index(tui._SHOW_CURSOR) > text.index(tui._HIDE_CURSOR)


def test_raw_mode_supported_requires_terminals_and_non_dumb_term(monkeypatch) -> None:
    class Stream:
        def __init__(self, *, tty: bool) -> None:
            self._tty = tty

        def isatty(self) -> bool:
            return self._tty

    monkeypatch.setattr(sys, "stdin", Stream(tty=True))
    monkeypatch.setattr(sys, "stdout", Stream(tty=True))
    monkeypatch.setenv("TERM", "xterm-256color")
    assert tui.raw_mode_supported() is True
    monkeypatch.setenv("TERM", "dumb")
    assert tui.raw_mode_supported() is False
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(sys, "stdout", Stream(tty=False))
    assert tui.raw_mode_supported() is False


class _CaptureOutput:
    def __init__(self, encoding: str = "utf-8") -> None:
        self.encoding = encoding
        self._buffer = io.StringIO()

    def write(self, text: str) -> int:
        return self._buffer.write(text)

    def flush(self) -> None:
        self._buffer.flush()

    def getvalue(self) -> str:
        return self._buffer.getvalue()


class _RecordingRenderer:
    def __init__(self) -> None:
        self.frames: list[list[str]] = []
        self.summary = ""

    def draw(self, lines: list[str]) -> None:
        self.frames.append(list(lines))

    def finish(self, summary: str) -> None:
        self.summary = summary


def _terminal(monkeypatch, *, rows: int = 24, columns: int = 80) -> None:
    monkeypatch.setattr(
        entrypoint_tui.shutil,
        "get_terminal_size",
        lambda *_args, **_kwargs: os.terminal_size((columns, rows)),
    )


def _patch_renderer(monkeypatch) -> _RecordingRenderer:
    renderer = _RecordingRenderer()
    monkeypatch.setattr(entrypoint_tui, "_Renderer", lambda: renderer)
    return renderer


@contextmanager
def _interrupt_session():
    def read_key():
        raise KeyboardInterrupt

    yield read_key


def test_single_byte_key_lookup_covers_uppercase_controls_and_other() -> None:
    cases = [
        (b"\r", "enter"),
        (b"\n", "enter"),
        (b" ", "space"),
        (b"k", "up"),
        (b"K", "up"),
        (b"j", "down"),
        (b"J", "down"),
        (b"\x03", "cancel"),
        (b"\x04", "cancel"),
        (b"q", "cancel"),
        (b"Q", "cancel"),
        (b"x", "other"),
    ]
    for raw, expected in cases:
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, raw)
            assert tui._read_key(read_fd) == expected, raw
        finally:
            os.close(read_fd)
            os.close(write_fd)


def test_read_key_cancels_timed_out_and_eof_escape_sequences() -> None:
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, b"\x1b[")
        assert tui._read_key(read_fd) == "cancel"
    finally:
        os.close(read_fd)
        os.close(write_fd)

    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, b"\x1b[")
        os.close(write_fd)
        assert tui._read_key(read_fd) == "cancel"
    finally:
        os.close(read_fd)

    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, b"\x1bO")
        assert tui._read_key(read_fd) == "cancel"
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_read_key_cancels_invalid_sequences_and_leaves_pending_keys() -> None:
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, b"\x1b[C\r")
        assert tui._read_key(read_fd) == "cancel"
        assert tui._read_key(read_fd) == "enter"
    finally:
        os.close(read_fd)
        os.close(write_fd)

    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, b"\x1bXj")
        assert tui._read_key(read_fd) == "cancel"
        assert tui._read_key(read_fd) == "down"
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_visible_window_returns_full_range_when_everything_fits() -> None:
    options = [
        tui.Option("a", "a", detail="detail"),
        tui.Option("b", "b"),
    ]
    assert tui._visible_window(options, cursor=1, budget=3) == (0, 2)
    assert tui._visible_window(options, cursor=0, budget=99) == (0, 2)


def test_visible_window_expands_alternately_around_cursor() -> None:
    options = [tui.Option(str(index), str(index)) for index in range(6)]
    assert tui._visible_window(options, cursor=2, budget=3) == (1, 4)
    assert tui._visible_window(options, cursor=0, budget=2) == (0, 2)
    assert tui._visible_window(options, cursor=5, budget=2) == (4, 6)


def test_visible_window_accounts_for_detail_heights_and_small_budgets() -> None:
    options = [
        tui.Option("a", "a"),
        tui.Option("b", "b", detail="detail"),
        tui.Option("c", "c"),
        tui.Option("d", "d"),
    ]
    assert tui._visible_window(options, cursor=1, budget=4) == (0, 3)
    assert tui._visible_window(options, cursor=1, budget=2) == (1, 2)
    assert tui._visible_window(options, cursor=1, budget=1) == (1, 2)


def test_next_enabled_wraps_and_skips_disabled() -> None:
    options = [
        tui.Option("a", "a"),
        tui.Option("b", "b", disabled=True),
        tui.Option("c", "c"),
    ]
    assert tui._next_enabled(options, 0, 1) == 2
    assert tui._next_enabled(options, 2, 1) == 0
    assert tui._next_enabled(options, 0, -1) == 2
    assert tui._next_enabled(options, 2, -1) == 0

    disabled = [tui.Option("bad", "bad", disabled=True)]
    assert tui._next_enabled(disabled, 0, 1) == 0


def test_initial_cursor_prefers_selected_enabled_then_first_enabled() -> None:
    options = [
        tui.Option("a", "a", disabled=True),
        tui.Option("b", "b"),
        tui.Option("c", "c"),
    ]
    assert tui._initial_cursor(options) == 1
    assert tui._initial_cursor(options, "a") == 1
    assert tui._initial_cursor(options, "c") == 2
    assert tui._initial_cursor(options, "missing") == 1
    assert tui._initial_cursor([tui.Option("bad", "bad", disabled=True)]) == 0


def test_option_rows_renders_ascii_and_unicode_single_markers() -> None:
    options = [
        tui.Option("a", "Alpha", hint="[hint]", description="first", detail="more", disabled=True),
        tui.Option("b", "Beta"),
    ]
    assert tui._option_rows(options, 0, 2, cursor=1, selected=None, ascii_marks=True) == [
        "  ( ) Alpha  [hint]  first",
        "      more",
        "> (*) Beta",
    ]
    assert tui._option_rows(options, 0, 2, cursor=0, selected=None, ascii_marks=False) == [
        "\u276f ● Alpha  [hint]  first",
        "      more",
        "  ○ Beta",
    ]


def test_option_rows_renders_multi_markers_and_window_slice() -> None:
    options = [
        tui.Option("a", "A"),
        tui.Option("b", "B"),
        tui.Option("c", "C", detail="dot"),
    ]
    assert tui._option_rows(options, 1, 3, cursor=1, selected={"a", "c"}, ascii_marks=True) == [
        "> [ ] B",
        "  [x] C",
        "      dot",
    ]
    assert tui._option_rows(options, 0, 1, cursor=0, selected={"a"}, ascii_marks=False) == [
        "\u276f [x] A"
    ]


def test_fit_truncates_with_ellipsis_and_handles_narrow_widths() -> None:
    assert tui._fit("abcdef", 6) == "abcdef"
    assert tui._fit("abcdef", 5) == "abcd…"
    assert tui._fit("abcdef", 1) == "a"
    assert tui._fit("abcdef", 0) == ""


def test_renderer_draw_and_finish_emit_expected_escape_sequences(monkeypatch) -> None:
    _terminal(monkeypatch, columns=12, rows=24)
    output = _CaptureOutput()
    renderer = tui._Renderer(output)

    renderer.draw(["short", "x" * 25])
    assert output.getvalue() == ("\r" + tui._CLEAR_BELOW + "short\n" + ("x" * 19) + "…\n")
    renderer.draw(["next"])
    assert output.getvalue().endswith("\r\x1b[2A" + tui._CLEAR_BELOW + "next\n")
    renderer.finish("? Title: done")
    assert output.getvalue().endswith("\r\x1b[1A" + tui._CLEAR_BELOW + "? Title: done\n")


def test_unicode_terminal_detects_utf_encodings() -> None:
    assert tui._unicode_terminal(_CaptureOutput("utf-8")) is True
    assert tui._unicode_terminal(_CaptureOutput("UTF8")) is True
    assert tui._unicode_terminal(_CaptureOutput("ascii")) is False
    assert tui._unicode_terminal(_CaptureOutput("")) is False


def test_row_budget_accounts_for_footer_lines_and_minimum(monkeypatch) -> None:
    _terminal(monkeypatch, rows=24)
    assert tui._row_budget(0) == 22
    assert tui._row_budget(1) == 21
    assert tui._row_budget(3) == 19
    _terminal(monkeypatch, rows=1)
    assert tui._row_budget(0) == 1
    assert tui._row_budget(5) == 1


def test_picker_lines_uses_footer_notice_budget_and_renders_notice(monkeypatch) -> None:
    _terminal(monkeypatch, rows=7)
    options = [tui.Option(chr(ord("a") + index), chr(ord("a") + index)) for index in range(6)]
    without_notice = tui._picker_lines(
        "Pick",
        "Controls",
        options,
        cursor=0,
        selected=set(),
        ascii_marks=True,
    )
    with_notice = tui._picker_lines(
        "Pick",
        "Controls",
        options,
        cursor=0,
        selected=set(),
        ascii_marks=True,
        notice="blocked",
    )
    assert without_notice[0] == "? Pick    Controls"
    assert without_notice[1] == "> [ ] a"
    assert without_notice[-1] == "  [ ] e"
    assert with_notice[-1] == "  ! blocked"
    assert with_notice[-2] == "  [ ] d"
    assert len(with_notice) == len(without_notice)


def test_toggle_option_reports_disabled_and_locked_without_mutating() -> None:
    checked = {"a"}
    disabled = tui.Option("bad", "bad", disabled=True)
    immutable, notice = tui._toggle_option(disabled, checked, set())
    assert immutable is checked
    assert notice == "bad is unavailable and cannot be selected"

    locked = tui.Option("must", "must", locked=True)
    immutable, notice = tui._toggle_option(locked, checked, {"must"})
    assert immutable is checked
    assert notice == "must is mandatory and stays selected"

    toggled, notice = tui._toggle_option(tui.Option("a", "a"), checked, set())
    assert toggled == set()
    assert notice == ""

    toggled, notice = tui._toggle_option(tui.Option("b", "b"), toggled, set())
    assert toggled == {"b"}
    assert notice == ""


def test_select_many_dedupes_initial_order_and_appends_toggled_in_option_order(
    monkeypatch, capsys
) -> None:
    options = [
        tui.Option("a", "a"),
        tui.Option("b", "b"),
        tui.Option("c", "c"),
        tui.Option("d", "d", locked=True),
    ]
    _patch_session(monkeypatch, ["down", "down", "space", "enter"])
    result = tui.select_many(
        "Profiles",
        options,
        selected=["b", "a", "b", "ghost"],
        locked=["d", "not-option"],
    )
    assert result == ["b", "a", "c", "d"]
    assert "? Profiles: b, a, c, d" in capsys.readouterr().out


def test_select_many_locked_notice_clears_after_next_key(monkeypatch) -> None:
    renderer = _patch_renderer(monkeypatch)
    options = [tui.Option("a", "a"), tui.Option("b", "b", locked=True)]
    _patch_session(monkeypatch, ["down", "space", "other", "enter"])
    result = tui.select_many("Pick", options, selected=["b"], locked=["b"])
    assert result == ["b"]
    assert len(renderer.frames) == 4
    assert not any(line.startswith("  ! ") for line in renderer.frames[1])
    assert "  ! b is mandatory and stays selected" in renderer.frames[2]
    assert renderer.frames[3] == renderer.frames[1]
    assert renderer.summary == "? Pick: b"


def test_select_many_disabled_notice_does_not_toggle(monkeypatch) -> None:
    renderer = _patch_renderer(monkeypatch)
    options = [
        tui.Option("bad", "bad", disabled=True),
        tui.Option("good", "good"),
    ]
    monkeypatch.setattr(entrypoint_tui, "_initial_cursor", lambda _options: 0)
    _patch_session(monkeypatch, ["space", "other", "down", "space", "enter"])
    result = tui.select_many("Pick any", options)
    assert result == ["good"]
    assert "  ! bad is unavailable and cannot be selected" in renderer.frames[1]
    assert not any(line.startswith("  ! ") for line in renderer.frames[2])
    assert renderer.summary == "? Pick any: good"


def test_select_one_default_fallback_uses_first_enabled(monkeypatch, capsys) -> None:
    options = [
        tui.Option("bad", "bad", disabled=True),
        tui.Option("good", "good"),
        tui.Option("other", "other"),
    ]
    _patch_session(monkeypatch, ["enter"])
    assert tui.select_one("Pick one", options, default=None) == "good"
    assert "? Pick one: good" in capsys.readouterr().out

    _patch_session(monkeypatch, ["enter"])
    assert tui.select_one("Pick one", options, default="missing") == "good"
    assert "? Pick one: good" in capsys.readouterr().out


def test_select_one_keyboard_interrupt_finishes_cancelled_and_reraises(monkeypatch) -> None:
    renderer = _patch_renderer(monkeypatch)
    monkeypatch.setattr(entrypoint_tui, "_raw_session", _interrupt_session)
    options = [tui.Option("a", "a")]
    with pytest.raises(KeyboardInterrupt):
        tui.select_one("Pick one", options)
    assert renderer.summary == "? Pick one: cancelled"


def test_select_many_keyboard_interrupt_finishes_cancelled_and_reraises(monkeypatch) -> None:
    renderer = _patch_renderer(monkeypatch)
    monkeypatch.setattr(entrypoint_tui, "_raw_session", _interrupt_session)
    options = [tui.Option("a", "a")]
    with pytest.raises(KeyboardInterrupt):
        tui.select_many("Pick any", options)
    assert renderer.summary == "? Pick any: cancelled"


def test_select_one_ascii_output_uses_ascii_controls_and_markers(monkeypatch) -> None:
    output = _CaptureOutput("ascii")
    monkeypatch.setattr(sys, "stdout", output)
    _terminal(monkeypatch, rows=24, columns=80)
    _patch_session(monkeypatch, ["enter"])
    options = [tui.Option("a", "Alpha"), tui.Option("b", "Beta")]
    assert tui.select_one("Pick one", options, default="a") == "a"
    text = output.getvalue()
    assert "? Pick one    up/down, enter select, q cancel" in text
    assert "> (*) Alpha" in text
    assert "  ( ) Beta" in text
    assert "↑/↓" not in text
    assert "●" not in text


def test_select_one_unicode_output_uses_unicode_controls_and_markers(monkeypatch) -> None:
    output = _CaptureOutput("utf-8")
    monkeypatch.setattr(sys, "stdout", output)
    _terminal(monkeypatch, rows=24, columns=80)
    _patch_session(monkeypatch, ["enter"])
    options = [tui.Option("a", "Alpha"), tui.Option("b", "Beta")]
    assert tui.select_one("Pick one", options, default="a") == "a"
    text = output.getvalue()
    assert "? Pick one    ↑/↓ · enter select · q cancel" in text
    assert "\u276f ● Alpha" in text
    assert "  ○ Beta" in text
    assert "up/down" not in text
    assert "(*)" not in text


def test_select_many_ascii_and_unicode_output(monkeypatch) -> None:
    ascii_output = _CaptureOutput("ascii")
    monkeypatch.setattr(sys, "stdout", ascii_output)
    _terminal(monkeypatch, rows=24, columns=80)
    _patch_session(monkeypatch, ["enter"])
    options = [tui.Option("a", "A"), tui.Option("b", "B")]
    assert tui.select_many("Pick any", options, selected=["b"]) == ["b"]
    ascii_text = ascii_output.getvalue()
    assert "up/down, space toggle, enter continue, q cancel" in ascii_text
    assert "> [ ] A" in ascii_text
    assert "  [x] B" in ascii_text
    assert "↑/↓" not in ascii_text

    unicode_output = _CaptureOutput("utf-8")
    monkeypatch.setattr(sys, "stdout", unicode_output)
    _patch_session(monkeypatch, ["enter"])
    assert tui.select_many("Pick any", options, selected=["b"]) == ["b"]
    unicode_text = unicode_output.getvalue()
    assert "↑/↓ · space toggle · enter continue · q cancel" in unicode_text
    assert "\u276f [ ] A" in unicode_text
    assert "  [x] B" in unicode_text
    assert "up/down" not in unicode_text


def test_select_many_footer_notice_shrinks_visible_rows(monkeypatch) -> None:
    renderer = _patch_renderer(monkeypatch)
    monkeypatch.setattr(sys, "stdout", _CaptureOutput("ascii"))
    _terminal(monkeypatch, rows=7, columns=80)
    options = [
        tui.Option(chr(ord("a") + index), chr(ord("A") + index), locked=index == 0)
        for index in range(6)
    ]
    _patch_session(monkeypatch, ["space", "other", "enter"])
    result = tui.select_many("Pick", options, selected=["a"], locked=["a"])
    assert result == ["a"]
    assert renderer.frames[0][1] == "> [x] A"
    assert any(line == "  [ ] E" for line in renderer.frames[0])
    assert not any(line == "  [ ] E" for line in renderer.frames[1])
    assert "  ! A is mandatory and stays selected" in renderer.frames[1]
    assert renderer.frames[2] == renderer.frames[0]


def test_raw_session_restores_terminal_on_normal_exit(monkeypatch) -> None:
    original = ["original"]
    restored: list[tuple[int, int, object]] = []
    input_fd = 7

    class FakeInput:
        def fileno(self) -> int:
            return input_fd

    output = _CaptureOutput("utf-8")

    monkeypatch.setattr(sys, "stdin", FakeInput())
    monkeypatch.setattr(sys, "stdout", output)
    monkeypatch.setattr(tui.termios, "tcgetattr", lambda _fd: original)
    monkeypatch.setattr(
        tui.termios, "tcsetattr", lambda fd, when, attrs: restored.append((fd, when, attrs))
    )
    raw_calls: list[int] = []
    monkeypatch.setattr(tui.tty, "setcbreak", raw_calls.append)

    with tui._raw_session() as read_key:
        assert callable(read_key)

    assert raw_calls == [input_fd]
    assert restored == [(input_fd, tui.termios.TCSADRAIN, original)]
    text = output.getvalue()
    assert text.index(tui._SHOW_CURSOR) > text.index(tui._HIDE_CURSOR)
