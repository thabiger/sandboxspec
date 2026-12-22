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
_ARROW_SEQUENCES = (*_UP_SEQUENCES, *_DOWN_SEQUENCES)

_SINGLE_KEYS: dict[bytes, str] = {
    b"\r": "enter",
    b"\n": "enter",
    b" ": "space",
    b"k": "up",
    b"K": "up",
    b"j": "down",
    b"J": "down",
    b"\x03": "cancel",
    b"\x04": "cancel",
    b"q": "cancel",
    b"Q": "cancel",
}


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


def _next_escape_byte(fd: int) -> bytes | None:
    if not select.select([fd], [], [], 0.02)[0]:
        return None
    return os.read(fd, 1) or None


def _is_escape_prefix(sequence: bytes) -> bool:
    return any(candidate.startswith(sequence) for candidate in _ARROW_SEQUENCES)


def _read_escape_sequence(fd: int) -> bytes:
    sequence = b"\x1b"
    # Bracket sequences are at most three bytes; read byte-by-byte so a
    # following Enter or Space typed in the same read stays buffered.
    for _ in range(2):
        chunk = _next_escape_byte(fd)
        if chunk is None:
            break
        sequence += chunk
        if sequence in _ARROW_SEQUENCES or not _is_escape_prefix(sequence):
            break
    return sequence


def _decode_escape_sequence(sequence: bytes) -> str:
    if sequence in _UP_SEQUENCES:
        return "up"
    if sequence in _DOWN_SEQUENCES:
        return "down"
    return "cancel"


def _read_key(fd: int) -> str:
    data = os.read(fd, 1)
    if not data:
        return "cancel"
    if data == b"\x1b":
        return _decode_escape_sequence(_read_escape_sequence(fd))
    return _SINGLE_KEYS.get(data, "other")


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


def _extend_window(
    heights: Sequence[int],
    bound: int,
    used: int,
    budget: int,
    step: int,
) -> tuple[int, int, bool]:
    candidate = bound + step
    if not 0 <= candidate < len(heights):
        return bound, used, False
    height = heights[candidate]
    if used + height > budget:
        return bound, used, False
    return candidate, used + height, True


def _visible_window(options: Sequence[Option], cursor: int, budget: int) -> tuple[int, int]:
    heights = [2 if option.detail else 1 for option in options]
    if sum(heights) <= budget:
        return 0, len(options)
    start = end = cursor
    used = heights[cursor]
    while True:
        end, used, grew_end = _extend_window(heights, end, used, budget, 1)
        start, used, grew_start = _extend_window(heights, start, used, budget, -1)
        if not (grew_end or grew_start):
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
    enabled = [index for index, option in enumerate(options) if not option.disabled]
    if not enabled:
        return 0
    for index in enabled:
        if selected is not None and options[index].value == selected:
            return index
    return enabled[0]


def _row_line(
    option: Option, label_width: int, *, cursor: bool, marker: str, ascii_marks: bool
) -> str:
    pointer = (">" if ascii_marks else "\u276f") if cursor else " "
    parts = [f"{pointer} {marker} {option.label.ljust(label_width)}"]
    if option.hint:
        parts.append(option.hint)
    if option.description:
        parts.append(option.description)
    return "  ".join(parts).rstrip()


def _option_marker(
    option: Option,
    index: int,
    *,
    cursor: int,
    selected: set[str] | None,
    ascii_marks: bool,
) -> str:
    if selected is not None:
        return "[x]" if option.value in selected else "[ ]"
    if ascii_marks:
        return "(*)" if index == cursor else "( )"
    return "●" if index == cursor else "○"


def _option_rows(  # noqa: PLR0913  picker render context parameters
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
        marker = _option_marker(
            option,
            index,
            cursor=cursor,
            selected=selected,
            ascii_marks=ascii_marks,
        )
        row = _row_line(
            option, label_width, cursor=index == cursor, marker=marker, ascii_marks=ascii_marks
        )
        rows.append(row)
        if option.detail:
            rows.append("      " + option.detail)
    return rows


def _ensure_options(options: Sequence[Option]) -> None:
    if not any(not option.disabled for option in options):
        raise ValueError("picker requires at least one enabled option")


def _picker_lines(  # noqa: PLR0913  picker render context parameters
    title: str,
    controls: str,
    options: Sequence[Option],
    cursor: int,
    *,
    selected: set[str] | None,
    ascii_marks: bool,
    notice: str = "",
) -> list[str]:
    footer_lines = 1 if notice else 0
    start, end = _visible_window(options, cursor, _row_budget(footer_lines))
    lines = [f"? {title}    {controls}"]
    lines.extend(
        _option_rows(
            options,
            start,
            end,
            cursor=cursor,
            selected=selected,
            ascii_marks=ascii_marks,
        )
    )
    if notice:
        lines.append(f"  ! {notice}")
    return lines


def _move_cursor(options: Sequence[Option], cursor: int, key: str) -> int:
    if key == "up":
        return _next_enabled(options, cursor, -1)
    if key == "down":
        return _next_enabled(options, cursor, 1)
    return cursor


def _initial_checked(
    options: Sequence[Option],
    initial_order: Sequence[str],
    locked_values: set[str],
) -> set[str]:
    option_values = {option.value for option in options}
    checked = {value for value in initial_order if value in option_values}
    checked.update(value for value in locked_values if value in option_values)
    return checked


def _toggle_option(
    option: Option,
    checked: set[str],
    locked_values: set[str],
) -> tuple[set[str], str]:
    if option.disabled:
        return checked, f"{option.label} is unavailable and cannot be selected"
    if option.value in locked_values:
        return checked, f"{option.label} is mandatory and stays selected"
    if option.value in checked:
        checked.remove(option.value)
    else:
        checked.add(option.value)
    return checked, ""


def _ordered_selection(
    options: Sequence[Option],
    initial_order: Sequence[str],
    checked: set[str],
) -> list[str]:
    ordered = [value for value in initial_order if value in checked]
    ordered.extend(
        option.value
        for option in options
        if option.value in checked and option.value not in ordered
    )
    return ordered


def _finish_multi(
    renderer: _Renderer,
    title: str,
    options: Sequence[Option],
    initial_order: Sequence[str],
    checked: set[str],
) -> list[str]:
    ordered = _ordered_selection(options, initial_order, checked)
    listing = ", ".join(ordered) if ordered else "(none)"
    renderer.finish(f"? {title}: {listing}")
    return ordered


def _apply_multi_key(
    options: Sequence[Option],
    cursor: int,
    key: str,
    checked: set[str],
    locked_values: set[str],
) -> tuple[int, set[str], str]:
    if key == "space":
        checked, notice = _toggle_option(options[cursor], checked, locked_values)
        return cursor, checked, notice
    return _move_cursor(options, cursor, key), checked, ""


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
                renderer.draw(
                    _picker_lines(
                        title,
                        controls,
                        options,
                        cursor,
                        selected=None,
                        ascii_marks=ascii_marks,
                    )
                )
                key = read_key()
                if key == "enter":
                    option = options[cursor]
                    renderer.finish(f"? {title}: {option.label}")
                    return option.value
                if key == "cancel":
                    renderer.finish(f"? {title}: cancelled")
                    raise Cancelled("interactive selection cancelled")
                cursor = _move_cursor(options, cursor, key)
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
    checked = _initial_checked(options, initial_order, locked_values)
    renderer = _Renderer()
    cursor = _initial_cursor(options)
    notice = ""
    with _raw_session() as read_key:
        try:
            while True:
                renderer.draw(
                    _picker_lines(
                        title,
                        controls,
                        options,
                        cursor,
                        selected=checked,
                        ascii_marks=ascii_marks,
                        notice=notice,
                    )
                )
                key = read_key()
                notice = ""
                if key == "enter":
                    return _finish_multi(renderer, title, options, initial_order, checked)
                if key == "cancel":
                    renderer.finish(f"? {title}: cancelled")
                    raise Cancelled("interactive selection cancelled")
                cursor, checked, notice = _apply_multi_key(
                    options, cursor, key, checked, locked_values
                )
        except KeyboardInterrupt:
            renderer.finish(f"? {title}: cancelled")
            raise
