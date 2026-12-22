"""Zero-dependency terminal pickers for interactive CLI selections.

Safety note: the raw terminal session restores termios attributes and cursor
visibility in ``finally`` so cancellation or render failures cannot leave the
caller's terminal unusable.
"""

from __future__ import annotations

import os
import select
import shutil
import sys
import termios
import tty
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Protocol, TextIO

from sandboxspec import bootstrap
from sandboxspec.domain.errors import Cancelled

_HIDE_CURSOR = "\x1b[?25l"
_SHOW_CURSOR = "\x1b[?25h"
_CLEAR_BELOW = "\x1b[J"

_UP_SEQUENCES = (b"\x1b[A", b"\x1bOA")
_DOWN_SEQUENCES = (b"\x1b[B", b"\x1bOB")


@dataclass(frozen=True)
class Option:
    """One selectable row rendered by an interactive picker."""

    value: str
    label: str
    # Short suffix rendered after the label, e.g. "[shipped]".
    hint: str = ""
    description: str = ""
    # Secondary dim line shown under the row, e.g. detection details.
    detail: str = ""
    # Locked rows stay selected in multi-select pickers.
    locked: bool = False
    # Disabled rows are visible but skipped by cursor movement and toggles.
    disabled: bool = False


class _TermSettings(Protocol):
    """Minimal settings surface needed to decide terminal picker support."""

    term: str


def raw_mode_supported(settings: _TermSettings | None = None) -> bool:
    """Return whether both ends of the terminal can host an in-place picker."""
    term = bootstrap.current_settings().term if settings is None else settings.term
    return sys.stdin.isatty() and sys.stdout.isatty() and term.lower() != "dumb"


@contextmanager
def _raw_session() -> Generator[Callable[[], str], None, None]:
    input_fd = sys.stdin.fileno()
    output = sys.stdout
    original = termios.tcgetattr(input_fd)
    try:
        tty.setcbreak(input_fd)
        output.write(_HIDE_CURSOR)
        output.flush()
        yield lambda: _read_key(input_fd)
    finally:
        termios.tcsetattr(input_fd, termios.TCSADRAIN, original)
        output.write(_SHOW_CURSOR)
        output.flush()


def _read_key(fd: int) -> str:
    data = os.read(fd, 1)
    if not data:
        return "cancel"
    if data == b"\x1b":
        sequence = data
        # Bracket sequences are exactly three bytes; read byte-by-byte so a
        # following Enter or Space typed in the same read stays buffered.
        for _ in range(2):
            if not select.select([fd], [], [], 0.02)[0]:
                break
            chunk = os.read(fd, 1)
            if not chunk:
                break
            sequence += chunk
            if sequence in (*_UP_SEQUENCES, *_DOWN_SEQUENCES):
                break
            if not any(
                candidate.startswith(sequence) for candidate in (*_UP_SEQUENCES, *_DOWN_SEQUENCES)
            ):
                break
        if sequence in _UP_SEQUENCES:
            return "up"
        if sequence in _DOWN_SEQUENCES:
            return "down"
        return "cancel"
    if data in (b"\r", b"\n"):
        return "enter"
    if data == b" ":
        return "space"
    if data in (b"k", b"K"):
        return "up"
    if data in (b"j", b"J"):
        return "down"
    if data in (b"\x03", b"\x04", b"q", b"Q"):
        return "cancel"
    return "other"


def _unicode_terminal(output: TextIO) -> bool:
    encoding = (getattr(output, "encoding", "") or "").lower()
    return "utf" in encoding


def _fit(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 1:
        return text[:width]
    return text[: width - 1] + "…"


class _Renderer:
    def __init__(self, output: TextIO | None = None) -> None:
        self._output = output if output is not None else sys.stdout
        self._lines = 0

    def draw(self, lines: Sequence[str]) -> None:
        width = max(20, shutil.get_terminal_size(fallback=(80, 24)).columns - 1)
        fitted = [_fit(line, width) for line in lines]
        prefix = f"\r\x1b[{self._lines}A" if self._lines else "\r"
        self._output.write(prefix + _CLEAR_BELOW + "\n".join(fitted) + "\n")
        self._output.flush()
        self._lines = len(fitted)

    def finish(self, summary: str) -> None:
        if self._lines:
            self._output.write(f"\r\x1b[{self._lines}A{_CLEAR_BELOW}")
            self._lines = 0
        self._output.write(summary + "\n")
        self._output.flush()


def _visible_window(options: Sequence[Option], cursor: int, budget: int) -> tuple[int, int]:
    heights = [2 if option.detail else 1 for option in options]
    if sum(heights) <= budget:
        return 0, len(options)
    start = end = cursor
    used = heights[cursor]
    while True:
        progressed = False
        if end + 1 < len(options) and used + heights[end + 1] <= budget:
            end += 1
            used += heights[end]
            progressed = True
        if start > 0 and used + heights[start - 1] <= budget:
            start -= 1
            used += heights[start]
            progressed = True
        if not progressed:
            break
    return start, end + 1


def _row_budget(footer_lines: int) -> int:
    rows = shutil.get_terminal_size(fallback=(80, 24)).lines
    return max(1, rows - 1 - footer_lines - 1)


def _next_enabled(options: Sequence[Option], cursor: int, step: int) -> int:
    count = len(options)
    index = cursor
    for _ in range(count):
        index = (index + step) % count
        if not options[index].disabled:
            return index
    return cursor


def _initial_cursor(options: Sequence[Option], selected: str | None = None) -> int:
    for index, option in enumerate(options):
        if option.disabled:
            continue
        if selected is not None and option.value == selected:
            return index
    for index, option in enumerate(options):
        if not option.disabled:
            return index
    return 0


def _row_line(
    option: Option, label_width: int, *, cursor: bool, marker: str, ascii_marks: bool
) -> str:
    pointer = (">" if ascii_marks else "❯") if cursor else " "
    parts = [f"{pointer} {marker} {option.label.ljust(label_width)}"]
    if option.hint:
        parts.append(option.hint)
    if option.description:
        parts.append(option.description)
    return "  ".join(parts).rstrip()


def _option_rows(
    options: Sequence[Option],
    start: int,
    end: int,
    *,
    cursor: int,
    selected: set[str] | None,
    ascii_marks: bool,
) -> list[str]:
    label_width = max(len(option.label) for option in options)
    rows: list[str] = []
    for index in range(start, end):
        option = options[index]
        if selected is not None:
            marker = "[x]" if option.value in selected else "[ ]"
        elif ascii_marks:
            marker = "(*)" if index == cursor else "( )"
        else:
            marker = "●" if index == cursor else "○"
        row = _row_line(
            option, label_width, cursor=index == cursor, marker=marker, ascii_marks=ascii_marks
        )
        if option.detail:
            rows.append(row)
            rows.append("      " + option.detail)
        else:
            rows.append(row)
    return rows


def _ensure_options(options: Sequence[Option]) -> None:
    if not any(not option.disabled for option in options):
        raise ValueError("picker requires at least one enabled option")


def select_one(
    title: str,
    options: Sequence[Option],
    *,
    default: str | None = None,
) -> str:
    """Prompt for exactly one option using an arrow-key list.

    Args:
        title: Header shown above the list and reused in the final summary.
        options: Selectable rows; disabled rows are shown but skipped.
        default: Value of the initially highlighted row.

    Returns:
        The chosen option's value.

    Raises:
        Cancelled: The operator pressed q/esc/Ctrl-C/Ctrl-D.
        ValueError: No enabled option was provided.
    """
    _ensure_options(options)
    ascii_marks = not _unicode_terminal(sys.stdout)
    controls = "up/down, enter select, q cancel" if ascii_marks else "↑/↓ · enter select · q cancel"
    renderer = _Renderer()
    cursor = _initial_cursor(options, default)
    with _raw_session() as read_key:
        try:
            while True:
                start, end = _visible_window(options, cursor, _row_budget(0))
                lines = [f"? {title}    {controls}"]
                lines.extend(
                    _option_rows(
                        options,
                        start,
                        end,
                        cursor=cursor,
                        selected=None,
                        ascii_marks=ascii_marks,
                    )
                )
                renderer.draw(lines)
                key = read_key()
                if key == "up":
                    cursor = _next_enabled(options, cursor, -1)
                elif key == "down":
                    cursor = _next_enabled(options, cursor, 1)
                elif key == "enter":
                    option = options[cursor]
                    renderer.finish(f"? {title}: {option.label}")
                    return option.value
                elif key == "cancel":
                    renderer.finish(f"? {title}: cancelled")
                    raise Cancelled("interactive selection cancelled")
        except KeyboardInterrupt:
            renderer.finish(f"? {title}: cancelled")
            raise


def select_many(
    title: str,
    options: Sequence[Option],
    *,
    selected: Sequence[str] = (),
    locked: Sequence[str] = (),
) -> list[str]:
    """Prompt for any number of options using an arrow-key checklist.

    Args:
        title: Header shown above the list and reused in the final summary.
        options: Selectable rows; disabled rows are shown but skipped.
        selected: Initially checked values.
        locked: Values that stay checked even when toggled.

    Returns:
        Checked values in initial order followed by newly toggled values in
        option order.

    Raises:
        Cancelled: The operator pressed q/esc/Ctrl-C/Ctrl-D.
        ValueError: No enabled option was provided.
    """
    _ensure_options(options)
    ascii_marks = not _unicode_terminal(sys.stdout)
    controls = (
        "up/down, space toggle, enter continue, q cancel"
        if ascii_marks
        else "↑/↓ · space toggle · enter continue · q cancel"
    )
    locked_values = set(locked)
    initial_order = list(dict.fromkeys(selected))
    option_values = {option.value for option in options}
    checked = {value for value in initial_order if value in option_values}
    checked.update(value for value in locked_values if value in option_values)
    renderer = _Renderer()
    cursor = _initial_cursor(options)
    notice = ""
    with _raw_session() as read_key:
        try:
            while True:
                footer_lines = 1 if notice else 0
                start, end = _visible_window(options, cursor, _row_budget(footer_lines))
                lines = [f"? {title}    {controls}"]
                lines.extend(
                    _option_rows(
                        options,
                        start,
                        end,
                        cursor=cursor,
                        selected=checked,
                        ascii_marks=ascii_marks,
                    )
                )
                if notice:
                    lines.append(f"  ! {notice}")
                renderer.draw(lines)
                key = read_key()
                notice = ""
                if key == "up":
                    cursor = _next_enabled(options, cursor, -1)
                elif key == "down":
                    cursor = _next_enabled(options, cursor, 1)
                elif key == "space":
                    option = options[cursor]
                    if option.disabled:
                        notice = f"{option.label} is unavailable and cannot be selected"
                    elif option.value in locked_values:
                        notice = f"{option.label} is mandatory and stays selected"
                    elif option.value in checked:
                        checked.remove(option.value)
                    else:
                        checked.add(option.value)
                elif key == "enter":
                    ordered = [value for value in initial_order if value in checked]
                    ordered.extend(
                        option.value
                        for option in options
                        if option.value in checked and option.value not in ordered
                    )
                    renderer.finish(f"? {title}: {', '.join(ordered) if ordered else '(none)'}")
                    return ordered
                elif key == "cancel":
                    renderer.finish(f"? {title}: cancelled")
                    raise Cancelled("interactive selection cancelled")
        except KeyboardInterrupt:
            renderer.finish(f"? {title}: cancelled")
            raise
