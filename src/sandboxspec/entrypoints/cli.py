"""CLI composition entry point: logging, settings scope, dispatch and error mapping.

Safety note: command failures are redacted before they reach stderr and map to
stable exit codes; one immutable settings snapshot and lazily built adapters
are bound per invocation so help or argument errors never validate catalogs or
state. CLI contract tests may monkeypatch ``sandboxspec.cli``'s two
legacy hooks; the bridge below honors only those two overrides.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from enum import IntEnum
from functools import wraps
from pathlib import Path
from typing import cast

from sandboxspec import bootstrap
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
from sandboxspec.domain.secrets import redact_text
from sandboxspec.services.ports import CommandRunner

USAGE = """usage: sandboxspec <command> [options]

Project commands (run from a project with .sandbox/sandbox.yaml):
  init       scaffold project-owned sandbox config from the catalog
  plan       review the project provisioning plan
  provision  create and commission the sandbox
  reconcile  apply supported mutable changes
  verify     read-only verification report
  connect    print native OpenCode/VS Code/SSH connection steps
  backup     create a manifest-backed backup
  restore    restore a backup into another declared project
  remove     backup-gated, confirmed sandbox removal

Configuration commands:
  config init|path        seed or locate user host configuration

Host commands:
  host plan|check|apply   review, check or apply the host baseline
  discover                write read-only native capability evidence

Legacy catalog projects remain available with --project NAME. Inside a project,
`plan --host` and `apply --host` target the host.
"""

_COMMANDS = {
    "config": ("sandboxspec.entrypoints.commands.config", "main"),
    "init": ("sandboxspec.entrypoints.commands.init", "main"),
    "plan": ("sandboxspec.entrypoints.commands.plan", "main"),
    "apply": ("sandboxspec.entrypoints.commands.apply", "main"),
    "provision": ("sandboxspec.entrypoints.commands.provision", "main"),
    "reconcile": ("sandboxspec.entrypoints.commands.reconcile", "main"),
    "verify": ("sandboxspec.entrypoints.commands.verify", "main"),
    "connect": ("sandboxspec.entrypoints.commands.connect", "main"),
    "backup": ("sandboxspec.entrypoints.commands.backup", "main"),
    "restore": ("sandboxspec.entrypoints.commands.restore", "main"),
    "remove": ("sandboxspec.entrypoints.commands.remove", "main"),
    "discover": ("sandboxspec.entrypoints.commands.discover", "main"),
    "host": ("sandboxspec.entrypoints.commands.host", "main"),
}

_STDERR_HANDLER_NAME = "sandboxspec-stderr"


class _StderrHandler(logging.StreamHandler):
    """Stream handler that writes diagnostics to the current standard error stream."""

    def emit(self, record: logging.LogRecord) -> None:
        """Write one formatted record to the current ``sys.stderr``."""
        self.stream = sys.stderr
        super().emit(record)


class _RedactingFormatter(logging.Formatter):
    """Formatter that applies shared credential redaction to diagnostics."""

    def format(self, record: logging.LogRecord) -> str:
        """Format a record and redact credential-shaped text."""
        return redact_text(super().format(record))


def configure_logging() -> None:
    """Configure process logging once with diagnostics on stderr.

    Installs a single redacting handler on the root logger at the fixed
    WARNING level so results on stdout and normal CLI stderr output remain
    unchanged. Repeated calls are no-ops, and existing handlers (for example
    pytest log capture) are preserved.
    """
    root = logging.getLogger()
    if any(handler.get_name() == _STDERR_HANDLER_NAME for handler in root.handlers):
        return
    handler = _StderrHandler()
    handler.set_name(_STDERR_HANDLER_NAME)
    handler.setLevel(logging.WARNING)
    handler.setFormatter(_RedactingFormatter("%(levelname)s: %(message)s"))
    root.addHandler(handler)
    if root.level == logging.NOTSET or root.level >= logging.WARNING:
        root.setLevel(logging.WARNING)


class ExitCode(IntEnum):
    """Stable process exit codes shared by all CLI entry points."""

    SUCCESS = 0
    INVALID_CONFIG = 2
    MISSING_CAPABILITY = 3
    SECURITY_BLOCK = 4
    CONFLICT_OR_DRIFT = 5
    RUNTIME_FAILURE = 6
    BACKUP_FAILURE = 7
    CANCELLED = 8


def build_command_parser(prog: str) -> argparse.ArgumentParser:
    """Create a command parser with the explicit legacy program name."""
    return argparse.ArgumentParser(prog=prog)


def add_project_argument(parser: argparse.ArgumentParser, *, default: str | None) -> None:
    """Add the standard ``--project`` option with its resolved default."""
    parser.add_argument("--project", default=default)


def add_confirm_hash_argument(parser: argparse.ArgumentParser) -> None:
    """Add the standard ``--confirm-hash`` reviewed-plan option."""
    parser.add_argument("--confirm-hash")


def add_backup_argument(parser: argparse.ArgumentParser, *, default: str | None) -> None:
    """Add the standard ``--backup`` option with its resolved default."""
    parser.add_argument("--backup", default=default)


_ERROR_EXIT_CODE_BY_TYPE: dict[type[AppError], ExitCode] = {
    ConfigError: ExitCode.INVALID_CONFIG,
    CapabilityError: ExitCode.MISSING_CAPABILITY,
    SecurityBlock: ExitCode.SECURITY_BLOCK,
    ConflictError: ExitCode.CONFLICT_OR_DRIFT,
    RuntimeFailure: ExitCode.RUNTIME_FAILURE,
    BackupError: ExitCode.BACKUP_FAILURE,
    Cancelled: ExitCode.CANCELLED,
    AppError: ExitCode.RUNTIME_FAILURE,
}


def _legacy_cli_override(name: str, marker_name: str) -> Callable[..., object] | None:
    shim = sys.modules.get("sandboxspec.cli")
    if shim is None:
        return None
    marker = getattr(shim, marker_name, None)
    candidate = getattr(shim, name, None)
    if marker is None or candidate is None or candidate is marker or not callable(candidate):
        return None
    return cast("Callable[..., object]", candidate)


def _runner_factory_override() -> Callable[[], CommandRunner] | None:
    override = _legacy_cli_override("build_runner", "_DEFAULT_BUILD_RUNNER")
    if override is None:
        return None
    return cast("Callable[[], CommandRunner]", override)


def _catalog_root_override() -> Callable[[], Path] | None:
    override = _legacy_cli_override("catalog_root", "_DEFAULT_CATALOG_ROOT")
    if override is None:
        return None

    def resolve() -> Path:
        return Path(cast("str | Path", override()))

    return resolve


@contextmanager
def invocation_scope(
    settings: bootstrap.AppSettings | None = None,
) -> Generator[bootstrap.App, None, None]:
    """Bind one settings snapshot and composition context for an invocation."""
    with bootstrap.settings_scope(settings) as resolved:
        active = bootstrap.active_app()
        if active is not None and active.settings is resolved:
            yield active
            return
        app = bootstrap.build_app(
            resolved,
            runner_factory=_runner_factory_override(),
            catalog_root_factory=_catalog_root_override(),
        )
        with bootstrap.use_app(app):
            yield app


def settings_bound[**P, R](function: Callable[P, R]) -> Callable[P, R]:
    """Wrap a command entry function so it runs inside one invocation context."""

    @wraps(function)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        with invocation_scope():
            return function(*args, **kwargs)

    return wrapper


def exit_code_for(error: AppError) -> int:
    """Return the stable CLI exit code for a domain error.

    Explicit legacy ``exit_code=`` overrides win for the CLI contract;
    otherwise the most specific registered type in the error's MRO selects the
    code, preserving subclass inheritance.

    Args:
        error: Domain error raised by a command or use case.

    Returns:
        Process exit code for the CLI edge.
    """
    override = getattr(error, "_exit_code_override", None)
    if override is not None:
        return int(override)
    for error_type in type(error).__mro__:
        code = _ERROR_EXIT_CODE_BY_TYPE.get(error_type)
        if code is not None:
            return int(code)
    return int(ExitCode.RUNTIME_FAILURE)


def _dispatch(argv: Sequence[str] | None = None) -> int:
    if not argv or argv[0] in {"-h", "--help"}:
        print(USAGE.rstrip())
        return 0
    command, rest = argv[0], list(argv[1:])
    target = _COMMANDS.get(command)
    if target is None:
        print(f"error: unknown command: {command}", file=sys.stderr)
        print(USAGE.rstrip(), file=sys.stderr)
        return int(ExitCode.INVALID_CONFIG)
    module_name, function_name = target
    module = __import__(module_name, fromlist=[function_name])
    return int(getattr(module, function_name)(rest))


def run_cli(main: Callable[[Sequence[str] | None], int], argv: Sequence[str] | None = None) -> int:
    """Run a CLI entry point inside one settings snapshot and map AppError codes."""
    configure_logging()
    try:
        with invocation_scope():
            return int(main(list(argv) if argv is not None else None))
    except AppError as exc:
        print(f"error: {redact_text(str(exc))}", file=sys.stderr)
        return exit_code_for(exc)
    except KeyboardInterrupt:
        print("cancelled", file=sys.stderr)
        return int(ExitCode.CANCELLED)


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch a sandboxspec command with stable error mapping."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    return run_cli(_dispatch, arguments)


if __name__ == "__main__":
    raise SystemExit(main())
