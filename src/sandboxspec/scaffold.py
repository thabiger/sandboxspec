"""CLI contract compatibility facade for the init interactive TTY check.

The implementation lives in :mod:`sandboxspec.entrypoints.commands.init`. This
module remains only for the CLI contract test that monkeypatches
``_interactive_available``; target code must import the init entry point or
services directly.
"""

from __future__ import annotations

from sandboxspec.entrypoints.commands.init import _interactive_available

__all__ = ["_interactive_available"]
