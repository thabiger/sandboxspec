"""Focused tests for the domain error hierarchy and CLI exit-code mapping."""

from __future__ import annotations

from collections.abc import Callable, Sequence

import pytest

from sandboxspec import errors
from sandboxspec.entrypoints import cli
from sandboxspec.errors import (
    AppError,
    BackupError,
    Cancelled,
    CapabilityError,
    ConfigError,
    ConflictError,
    ExitCode,
    RuntimeFailure,
    SecurityBlock,
)

_DOMAIN_ERRORS = (
    AppError,
    ConfigError,
    CapabilityError,
    SecurityBlock,
    ConflictError,
    RuntimeFailure,
    BackupError,
    Cancelled,
)


class _CustomConfigError(ConfigError):
    pass


class _CustomAppError(AppError):
    pass


def _raisers(error: BaseException) -> Callable[[Sequence[str] | None], int]:
    def fail(_argv: Sequence[str] | None) -> int:
        raise error

    return fail


def test_cli_exit_code_values_are_stable() -> None:
    assert int(cli.ExitCode.SUCCESS) == 0
    assert int(cli.ExitCode.INVALID_CONFIG) == 2
    assert int(cli.ExitCode.MISSING_CAPABILITY) == 3
    assert int(cli.ExitCode.SECURITY_BLOCK) == 4
    assert int(cli.ExitCode.CONFLICT_OR_DRIFT) == 5
    assert int(cli.ExitCode.RUNTIME_FAILURE) == 6
    assert int(cli.ExitCode.BACKUP_FAILURE) == 7
    assert int(cli.ExitCode.CANCELLED) == 8


def test_domain_errors_declare_no_ui_exit_code_attributes() -> None:
    assert "ExitCode" not in vars(errors)
    for error_type in _DOMAIN_ERRORS:
        assert "exit_code" not in error_type.__dict__
        assert not hasattr(error_type, "exit_code")
        error = error_type("message")
        assert not hasattr(error, "exit_code")
        assert not hasattr(error, "_exit_code_override")


def test_errors_module_lazily_reexports_canonical_cli_exit_code() -> None:
    assert ExitCode is cli.ExitCode
    assert errors.ExitCode is cli.ExitCode
    assert "ExitCode" not in vars(errors)
    with pytest.raises(AttributeError, match="NotAnExitCode"):
        errors.__getattr__("NotAnExitCode")


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ConfigError("bad config"), 2),
        (CapabilityError("missing tool"), 3),
        (SecurityBlock("blocked"), 4),
        (ConflictError("conflict"), 5),
        (RuntimeFailure("runtime failure"), 6),
        (BackupError("backup failure"), 7),
        (Cancelled("cancelled"), 8),
        (AppError("generic error"), 6),
        (AppError("override error", exit_code=cli.ExitCode.BACKUP_FAILURE), 7),
        (_CustomConfigError("subset config"), 2),
        (_CustomAppError("subset app"), 6),
    ],
)
def test_cli_maps_domain_errors_and_legacy_overrides(
    error: AppError,
    expected: int,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.exit_code_for(error) == expected
    assert cli.run_cli(_raisers(error), []) == expected
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"error: {error}\n"


def test_cli_maps_keyboard_interrupt_to_cancelled(capsys: pytest.CaptureFixture[str]) -> None:
    def interrupt(_argv: Sequence[str] | None) -> int:
        raise KeyboardInterrupt

    assert cli.run_cli(interrupt, []) == int(cli.ExitCode.CANCELLED)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "cancelled\n"
