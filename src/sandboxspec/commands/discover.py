"""Compatibility facade for the discover command."""

from __future__ import annotations

from sandboxspec.entrypoints.commands.discover import COMMANDS, discover, main

__all__ = ["COMMANDS", "discover", "main"]
