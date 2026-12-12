"""Application errors and stable exit codes."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """Stable process exit codes shared by all entry points."""

    SUCCESS = 0
    INVALID_CONFIG = 2
    MISSING_CAPABILITY = 3
    SECURITY_BLOCK = 4
    CONFLICT_OR_DRIFT = 5
    RUNTIME_FAILURE = 6
    BACKUP_FAILURE = 7
    CANCELLED = 8


class AppError(Exception):
    """Base error carrying a stable process exit code."""

    exit_code = ExitCode.RUNTIME_FAILURE

    def __init__(self, message: str, *, exit_code: ExitCode | None = None) -> None:
        """Initialize an application error with an optional exit code."""
        super().__init__(message)
        if exit_code is not None:
            self.exit_code = exit_code


class ConfigError(AppError):
    """Invalid trusted configuration or schema."""

    exit_code = ExitCode.INVALID_CONFIG


class CapabilityError(AppError):
    """A required native capability or executable is unavailable."""

    exit_code = ExitCode.MISSING_CAPABILITY


class SecurityBlock(AppError):
    """A security invariant or approval gate blocked the operation."""

    exit_code = ExitCode.SECURITY_BLOCK


class ConflictError(AppError):
    """Native state conflicts with declared intent or has drifted."""

    exit_code = ExitCode.CONFLICT_OR_DRIFT


class RuntimeFailure(AppError):
    """A native or orchestration command failed at runtime."""

    exit_code = ExitCode.RUNTIME_FAILURE


class BackupError(AppError):
    """Backup creation or validation failed."""

    exit_code = ExitCode.BACKUP_FAILURE


class Cancelled(AppError):
    """The operator cancelled or confirmation was unavailable."""

    exit_code = ExitCode.CANCELLED
