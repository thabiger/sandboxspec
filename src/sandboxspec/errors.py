"""Domain error hierarchy for expected application failures."""

from __future__ import annotations

from enum import IntEnum
from importlib import import_module


class AppError(Exception):
    """Base error for expected application failures."""

    def __init__(self, message: str, *, exit_code: int | None = None) -> None:
        """Initialize an application error.

        Args:
            message: Human-readable error message.
            exit_code: Compatibility override for the CLI contract; canonical
                mapping lives in ``sandboxspec.cli`` and is stored only when
                supplied.
        """
        super().__init__(message)
        if exit_code is not None:
            self._exit_code_override = exit_code


class ConfigError(AppError):
    """Invalid trusted configuration or schema."""


class CapabilityError(AppError):
    """A required native capability or executable is unavailable."""


class SecurityBlock(AppError):
    """A security invariant or approval gate blocked the operation."""


class ConflictError(AppError):
    """Native state conflicts with declared intent or has drifted."""


class RuntimeFailure(AppError):
    """A native or orchestration command failed at runtime."""


class BackupError(AppError):
    """Backup creation or validation failed."""


class Cancelled(AppError):
    """The operator cancelled or confirmation was unavailable."""


def __getattr__(name: str) -> type[IntEnum]:
    """Resolve legacy UI-only names lazily for the CLI contract."""
    if name == "ExitCode":
        return import_module("sandboxspec.cli").ExitCode
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
