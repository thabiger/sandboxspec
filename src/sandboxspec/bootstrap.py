"""Composition root: snapshot settings once and build core runtime dependencies.

Safety note: the runner is built from one immutable environment snapshot so
cloud variables and PATH cannot change mid-invocation.
"""

from __future__ import annotations

from collections.abc import Generator, Mapping
from contextlib import contextmanager
from pathlib import Path

from sandboxspec import config
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.state_store import StateStore


def load_settings(environ: Mapping[str, str] | None = None) -> config.AppSettings:
    """Read one immutable settings snapshot from an injected mapping or process env.

    Args:
        environ: Optional environment mapping; defaults to reading
            ``os.environ`` exactly once.

    Returns:
        A frozen :class:`config.AppSettings` snapshot preserving legacy defaults.
    """
    return config.load_settings(environ)


@contextmanager
def settings_scope(
    settings: config.AppSettings | None = None,
) -> Generator[config.AppSettings, None, None]:
    """Bind one settings snapshot for a CLI invocation.

    Nested scopes reuse the active snapshot so command helpers and direct
    command entry points cannot observe mid-invocation environment changes.

    Args:
        settings: Optional explicit snapshot; otherwise the active snapshot is
            reused or the current environment is read once.

    Yields:
        The settings snapshot bound to the current execution context.
    """
    with config.settings_scope(settings) as resolved:
        yield resolved


def current_settings() -> config.AppSettings:
    """Return the active settings snapshot, or read the environment for direct calls."""
    return config.current_settings()


def build_runner(settings: config.AppSettings | None = None) -> Runner:
    """Create a trusted native runner from explicit settings.

    Args:
        settings: Snapshot holding PATH, the full base environment and the
            default command timeout; defaults to the active snapshot for direct
            helper calls.

    Returns:
        A runner whose child processes only see the snapshotted environment.
    """
    resolved = settings if settings is not None else config.current_settings()
    return Runner(
        path_env=resolved.path_env,
        env=resolved.base_env,
        timeout=resolved.command_timeout,
    )


def build_state(
    settings: config.AppSettings | None = None,
    root: str | Path | None = None,
    *,
    repo_root: str | Path | None = None,
) -> StateStore:
    """Create the runtime state store from explicit settings.

    Args:
        settings: Snapshot holding the catalog and state roots; defaults to the
            active snapshot for direct helper calls.
        root: Optional explicit state root override.
        repo_root: Optional catalog/repository root used to refuse state inside
            the repository.

    Returns:
        A private state store bound to this snapshot.
    """
    resolved = settings if settings is not None else config.current_settings()
    resolved_repo = Path(repo_root) if repo_root is not None else config.catalog_root(resolved)
    return StateStore(root, repo_root=resolved_repo, settings=resolved)
