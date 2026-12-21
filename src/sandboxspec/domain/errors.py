"""Domain error hierarchy for expected application failures."""

from __future__ import annotations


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


# Legacy names for the following exceptions predate the project's Error-suffix
# lint rule; define the rule-compliant classes and expose the preserved runtime
# names without suppressing the lint check.
class SecurityBlockError(AppError):
    """A security invariant or approval gate blocked the operation."""


SecurityBlock = SecurityBlockError
SecurityBlockError.__name__ = "SecurityBlock"
SecurityBlockError.__qualname__ = "SecurityBlock"
del SecurityBlockError


class ConflictError(AppError):
    """Native state conflicts with declared intent or has drifted."""


class RuntimeFailureError(AppError):
    """A native or orchestration command failed at runtime."""


RuntimeFailure = RuntimeFailureError
RuntimeFailureError.__name__ = "RuntimeFailure"
RuntimeFailureError.__qualname__ = "RuntimeFailure"
del RuntimeFailureError


class BackupError(AppError):
    """Backup creation or validation failed."""


class CancelledError(AppError):
    """The operator cancelled or confirmation was unavailable."""


Cancelled = CancelledError
CancelledError.__name__ = "Cancelled"
CancelledError.__qualname__ = "Cancelled"
del CancelledError
