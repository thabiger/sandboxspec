"""Compatibility shim re-exporting terminal pickers from ``entrypoints.tui``.

The implementation lives in :mod:`sandboxspec.entrypoints.tui`; this module
keeps legacy imports and module-attribute monkeypatches working.
"""

from __future__ import annotations

import os
import select
import shutil
import sys
import termios
import tty

from sandboxspec.entrypoints.tui import (
    _CLEAR_BELOW,
    _DOWN_SEQUENCES,
    _HIDE_CURSOR,
    _SHOW_CURSOR,
    _UP_SEQUENCES,
    Option,
    _ensure_options,
    _fit,
    _initial_cursor,
    _next_enabled,
    _option_rows,
    _raw_session,
    _read_key,
    _Renderer,
    _row_budget,
    _row_line,
    _TermSettings,
    _unicode_terminal,
    _visible_window,
    raw_mode_supported,
    select_many,
    select_one,
)

__all__ = [
    "_CLEAR_BELOW",
    "_DOWN_SEQUENCES",
    "_HIDE_CURSOR",
    "_SHOW_CURSOR",
    "_UP_SEQUENCES",
    "Option",
    "_Renderer",
    "_TermSettings",
    "_ensure_options",
    "_fit",
    "_initial_cursor",
    "_next_enabled",
    "_option_rows",
    "_raw_session",
    "_read_key",
    "_row_budget",
    "_row_line",
    "_unicode_terminal",
    "_visible_window",
    "os",
    "raw_mode_supported",
    "select",
    "select_many",
    "select_one",
    "shutil",
    "sys",
    "termios",
    "tty",
]
