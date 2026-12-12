"""Application errors and stable exit codes."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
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
        super().__init__(message)
        if exit_code is not None:
            self.exit_code = exit_code


class ConfigError(AppError):
    exit_code = ExitCode.INVALID_CONFIG


class CapabilityError(AppError):
    exit_code = ExitCode.MISSING_CAPABILITY


class SecurityBlock(AppError):
    exit_code = ExitCode.SECURITY_BLOCK


class ConflictError(AppError):
    exit_code = ExitCode.CONFLICT_OR_DRIFT


class RuntimeFailure(AppError):
    exit_code = ExitCode.RUNTIME_FAILURE


class BackupError(AppError):
    exit_code = ExitCode.BACKUP_FAILURE


class Cancelled(AppError):
    exit_code = ExitCode.CANCELLED
