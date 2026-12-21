"""Shared CLI helpers: logging setup, confirmation binding, redacted output and error mapping."""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import IntEnum
from functools import wraps
from pathlib import Path

from sandboxspec import config
from sandboxspec import project as project_model
from sandboxspec.adapters import catalog_repository
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import plan as plan_model
from sandboxspec.domain import values
from sandboxspec.domain.catalog import PlatformSpec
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


@dataclass(frozen=True)
class ProjectTarget:
    """Resolved project name and catalog/project configuration roots."""

    name: str
    catalog_root: Path
    project_root: Path | None = None


def catalog_root() -> Path:
    """Return the active package or overridden catalog root."""
    return config.catalog_root()


def current_settings() -> config.AppSettings:
    """Return the active settings snapshot for presentation helpers."""
    return config.current_settings()


def resolve_project_target(
    project_name: str | None = None,
    *,
    start_dir: str | Path | None = None,
    catalog_root: str | Path | None = None,
) -> ProjectTarget:
    """Resolve a legacy named project or a project-owned ``.sandbox`` workspace."""
    catalog = (
        Path(catalog_root).resolve()
        if catalog_root is not None
        else config.catalog_root().resolve()
    )
    explicit = project_name if project_name is not None else project_from_environment()
    location = catalog_repository.discover_workspace_project(
        start_dir if start_dir is not None else Path.cwd()
    )
    workspace_name: str | None = None
    if location is not None:
        repository = catalog_repository.CatalogRepository(
            catalog, settings=config.current_settings()
        )
        workspace_project = repository.project(None, project_root=location.project_root)
        workspace_name = workspace_project.name
        if explicit is None or explicit == workspace_name:
            return ProjectTarget(workspace_name, catalog, location.project_root)
    if explicit:
        legacy_path = catalog / "projects" / f"{explicit}.yaml"
        if legacy_path.is_file():
            return ProjectTarget(values.validate_project_name(explicit), catalog, None)
        if workspace_name is not None:
            raise ConfigError(
                f"project {explicit!r} not found; the workspace manifest declares "
                f"{workspace_name!r}"
            )
        raise ConfigError(
            f"project composition not found: projects/{explicit}.yaml or .sandbox/sandbox.yaml"
        )
    raise Cancelled("PROJECT is required or run inside a project containing .sandbox/sandbox.yaml")


def project_context(
    project_name: str | None = None,
    *,
    start_dir: str | Path | None = None,
) -> project_model.ProjectContext:
    """Load a project context from the current workspace or legacy project name."""
    target = resolve_project_target(project_name, start_dir=start_dir)
    return project_model.load_context(
        target.name,
        root=target.catalog_root,
        state=build_state(),
        runner=build_runner(),
        project_root=target.project_root,
    )


def project_from_environment(settings: config.AppSettings | None = None) -> str | None:
    """Return the PROJECT value from explicit settings or the active snapshot."""
    resolved = settings if settings is not None else config.current_settings()
    value = (resolved.project or "").strip()
    return value or None


def backup_from_environment(settings: config.AppSettings | None = None) -> str | None:
    """Return the BACKUP value from explicit settings or the active snapshot."""
    resolved = settings if settings is not None else config.current_settings()
    value = (resolved.backup or "").strip()
    return value or None


def build_state(root: Path | None = None) -> StateStore:
    """Create the runtime state store, refusing state inside the repository."""
    return StateStore(root, repo_root=catalog_root(), settings=config.current_settings())


def build_runner() -> Runner:
    """Create a trusted native command runner from the active settings snapshot."""
    settings = config.current_settings()
    return Runner(
        path_env=settings.path_env,
        env=settings.base_env,
        timeout=settings.command_timeout,
    )


def load_platform() -> PlatformSpec:
    """Load the trusted platform configuration."""
    repository = catalog_repository.CatalogRepository(
        catalog_root(), settings=config.current_settings()
    )
    return repository.platform()


def plan_hash(*parts: str) -> str:
    """Return a deterministic digest for reviewed plan inputs."""
    return plan_model.digest_for(*parts)


def print_plan(title: str, body: str, *, digest: str | None = None) -> None:
    """Print a redacted plan body and optional confirmation digest."""
    print(f"== {title} ==")
    print(redact_text(body.rstrip()))
    if digest:
        print(f"\nplan hash: {digest}")
        print(f"apply with: --confirm-hash {digest}")


def require_confirmation(
    *,
    digest: str,
    provided_hash: str | None,
    prompt: str,
    typed_value: str | None = None,
) -> None:
    """Bind a noninteractive apply to the exact reviewed plan, or ask interactively."""
    if provided_hash:
        if provided_hash != digest:
            raise Cancelled("confirmation hash does not match the current reviewed plan")
        return
    if not sys.stdin.isatty():
        raise Cancelled(
            "interactive confirmation is unavailable; rerun with the exact --confirm-hash"
        )
    print()
    print(redact_text(prompt))
    if typed_value:
        print(f"type this exact value to continue: {typed_value}")
        answer = input("> ").strip()
        if answer != typed_value:
            raise Cancelled("typed confirmation did not match")
        return
    answer = input(f"type the first 12 characters of plan hash {digest[:12]} to continue: ").strip()
    if answer != digest[:12]:
        raise Cancelled("plan hash confirmation did not match")


@contextmanager
def settings_scope(
    settings: config.AppSettings | None = None,
) -> Generator[config.AppSettings, None, None]:
    """Bind one environment snapshot for a CLI invocation or direct command call."""
    with config.settings_scope(settings) as resolved:
        yield resolved


def settings_bound[**P, R](function: Callable[P, R]) -> Callable[P, R]:
    """Wrap a command entry function so it runs inside one settings snapshot."""

    @wraps(function)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        with settings_scope():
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


def run_cli(main: Callable[[Sequence[str] | None], int], argv: Sequence[str] | None = None) -> int:
    """Run a CLI entry point inside one settings snapshot and map AppError codes."""
    configure_logging()
    try:
        with settings_scope():
            return int(main(list(argv) if argv is not None else None))
    except AppError as exc:
        print(f"error: {redact_text(str(exc))}", file=sys.stderr)
        return exit_code_for(exc)
    except KeyboardInterrupt:
        print("cancelled", file=sys.stderr)
        return int(ExitCode.CANCELLED)
