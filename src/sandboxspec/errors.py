"""Compatibility shim re-exporting the domain error hierarchy.

The implementation lives in :mod:`sandboxspec.domain.errors`; this module keeps
legacy imports working and lazily resolves the CLI ``ExitCode``
alias without putting UI exit codes into the domain layer.
"""

from __future__ import annotations

from enum import IntEnum
from importlib import import_module

from sandboxspec.domain.errors import (
    AppError,
    BackupError,
    Cancelled,
    CapabilityError,
    ConfigError,
    ConflictError,
    RuntimeFailure,
    SecurityBlock,
)

__all__ = [
    "AppError",
    "BackupError",
    "Cancelled",
    "CapabilityError",
    "ConfigError",
    "ConflictError",
    "RuntimeFailure",
    "SecurityBlock",
]


def __getattr__(name: str) -> type[IntEnum]:
    """Resolve legacy UI-only names lazily for the CLI contract."""
    if name == "ExitCode":
        return import_module("sandboxspec.cli").ExitCode
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
