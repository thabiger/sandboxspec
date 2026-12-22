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
