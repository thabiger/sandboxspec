"""Shared CLI helpers: confirmation binding, redacted output and error mapping."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sandboxspec import config
from sandboxspec import plan as plan_model
from sandboxspec.errors import AppError, Cancelled, ConfigError, ExitCode
from sandboxspec.runner import Runner, redact_text
from sandboxspec.state import StateStore

if TYPE_CHECKING:
    from sandboxspec import project as project_model


@dataclass(frozen=True)
class ProjectTarget:
    """Resolved project name and catalog/project configuration roots."""

    name: str
    catalog_root: Path
    project_root: Path | None = None


def catalog_root() -> Path:
    """Return the active package or overridden catalog root."""
    return config.catalog_root()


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
    location = config.discover_workspace_project(start_dir if start_dir is not None else Path.cwd())
    workspace_name: str | None = None
    if location is not None:
        workspace_project = config.load_project(catalog, None, project_root=location.project_root)
        workspace_name = workspace_project["name"]
        if explicit is None or explicit == workspace_name:
            return ProjectTarget(workspace_name, catalog, location.project_root)
    if explicit:
        legacy_path = catalog / "projects" / f"{explicit}.yaml"
        if legacy_path.is_file():
            return ProjectTarget(config.validate_project_name(explicit), catalog, None)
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
    from sandboxspec import project as project_model

    target = resolve_project_target(project_name, start_dir=start_dir)
    return project_model.load_context(
        target.name,
        root=target.catalog_root,
        state=build_state(),
        runner=build_runner(),
        project_root=target.project_root,
    )


def project_from_environment() -> str | None:
    """Return the PROJECT environment variable when set."""
    value = os.environ.get("PROJECT", "").strip()
    return value or None


def backup_from_environment() -> str | None:
    """Return the BACKUP environment variable when set."""
    value = os.environ.get("BACKUP", "").strip()
    return value or None


def build_state(root: Path | None = None) -> StateStore:
    """Create the runtime state store, refusing state inside the repository."""
    return StateStore(root, repo_root=catalog_root())


def build_runner() -> Runner:
    """Create a trusted native command runner."""
    return Runner()


def load_platform() -> dict[str, Any]:
    """Load the trusted platform configuration."""
    return config.load_platform(catalog_root())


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


def run_cli(main: Callable[[Sequence[str] | None], int], argv: Sequence[str] | None = None) -> int:
    """Run a CLI entry point and map AppError to a stable exit code."""
    try:
        return int(main(list(argv) if argv is not None else None))
    except AppError as exc:
        print(f"error: {redact_text(str(exc))}", file=sys.stderr)
        return int(exc.exit_code)
    except KeyboardInterrupt:
        print("cancelled", file=sys.stderr)
        return int(ExitCode.CANCELLED)
