"""Compatibility shim for the native runner adapter.

The implementation lives in :mod:`sandboxspec.adapters.native_runner`. Legacy
imports keep working here; new callers import the adapter directly.
"""

from __future__ import annotations

from sandboxspec.adapters.native_runner import CommandResult, Runner, display_argv
from sandboxspec.domain.secrets import redact_text

__all__ = ["CommandResult", "Runner", "display_argv", "redact_text"]
