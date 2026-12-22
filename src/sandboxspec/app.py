"""CLI contract compatibility facade for the command dispatcher.

The implementation lives in :mod:`sandboxspec.entrypoints.cli`. This module
remains only for CLI contract tests that import ``sandboxspec.app``;
target code must import :mod:`sandboxspec.entrypoints.cli` instead.
"""

from __future__ import annotations

from sandboxspec.entrypoints.cli import main

__all__ = ["main"]
