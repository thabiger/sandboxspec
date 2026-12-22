"""Compatibility shim for legacy scaffold helpers and init entry points.

Pure scaffold models and rules live in :mod:`sandboxspec.domain.scaffold`,
catalog orchestration and file writes live in
:mod:`sandboxspec.services.scaffold_project` and
:mod:`sandboxspec.adapters.workspace_files`, and CLI/TUI presentation lives in
:mod:`sandboxspec.entrypoints.commands.init`, :mod:`sandboxspec.entrypoints.tui`
and :mod:`sandboxspec.entrypoints.presentation`.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from sandboxspec import bootstrap
from sandboxspec.domain.scaffold import (
    DEFAULT_LOCAL_ENDPOINT,
    LOCAL_DEFAULT_PROFILES,
    InitSelection,
    ScaffoldResult,
    TemplateMatch,
    derive_project_name,
    starter_environment,
)
from sandboxspec.entrypoints import presentation, tui
from sandboxspec.entrypoints.commands import init as init_command
from sandboxspec.entrypoints.presentation import format_scaffold
from sandboxspec.services.scaffold_project import ScaffoldProjectService

_LOCAL_DEFAULT_PROFILES = LOCAL_DEFAULT_PROFILES
_InitSelection = InitSelection
_starter_environment = starter_environment

_interactive_available = init_command._interactive_available
_read_prompt = init_command._read_prompt
_prompt_choice = init_command._prompt_choice
_select_choice = init_command._select_choice
_template_options = init_command._template_options
_profile_options = init_command._profile_options
_interactive_selection = init_command._interactive_selection
main = init_command.main


def _service(catalog_root: str | Path) -> ScaffoldProjectService:
    return bootstrap.build_scaffold_project_service(Path(catalog_root))


def _pattern_matches(project_root: Path, pattern: str) -> bool:
    return bool(bootstrap.build_workspace_files().match_patterns(project_root, (pattern,)))


def _template_description(catalog: Path, name: str, project_root: Path | None) -> tuple[str, str]:
    return _service(catalog).template_description(name, project_root)


def match_templates(project_root: str | Path, catalog_root: str | Path) -> list[TemplateMatch]:
    """Return catalog templates whose detect patterns match the project."""
    return _service(catalog_root).match_templates(project_root)


def detect_template(project_root: str | Path, catalog_root: str | Path) -> str:
    """Select a catalog template from declarative detect patterns."""
    return _service(catalog_root).detect_template(project_root)


def format_template_list(catalog_root: str | Path, project_root: str | Path | None = None) -> str:
    """Render effective templates with provenance and detection metadata."""
    rows = _service(catalog_root).template_listing_rows(project_root)
    return presentation.format_template_list(rows)


def format_profile_list(catalog_root: str | Path, project_root: str | Path | None = None) -> str:
    """Render effective profiles with provenance and descriptions."""
    rows = _service(catalog_root).profile_listing_rows(project_root)
    return presentation.format_profile_list(rows)


def starter_profiles(
    catalog_root: str | Path,
    template_name: str,
    *,
    project_root: str | Path | None = None,
    extra_profiles: Sequence[str] = (),
    excluded_profiles: Sequence[str] = (),
    inference_mode: str = "local-only",
) -> list[str]:
    """Return the reviewed starter profile set for a template and inference mode."""
    return _service(catalog_root).starter_profiles(
        template_name,
        project_root=project_root,
        extra_profiles=extra_profiles,
        excluded_profiles=excluded_profiles,
        inference_mode=inference_mode,
    )


def validate_starter_profiles(
    catalog_root: str | Path,
    profiles: Sequence[str],
    *,
    project_root: str | Path | None = None,
    inference_mode: str = "local-only",
) -> list[str]:
    """Validate an explicit starter profile selection for the chosen inference mode."""
    return _service(catalog_root).validate_starter_profiles(
        profiles,
        project_root=project_root,
        inference_mode=inference_mode,
    )


def starter_manifest(
    catalog_root: str | Path,
    *,
    name: str,
    template: str,
    connection: str = "desktop-ssh",
    host_workspace: bool = False,
    project_root: str | Path | None = None,
    profiles: Sequence[str] | None = None,
    inference_mode: str = "local-only",
    local_endpoint: str | None = None,
) -> dict[str, object]:
    """Build the project-owned composition manifest for a starter."""
    return _service(catalog_root).starter_manifest(
        name=name,
        template=template,
        connection=connection,
        host_workspace=host_workspace,
        project_root=project_root,
        profiles=profiles,
        inference_mode=inference_mode,
        local_endpoint=local_endpoint,
    )


def scaffold_project(
    project_root: str | Path,
    *,
    catalog_root: str | Path,
    name: str | None = None,
    template: str | None = None,
    connection: str = "desktop-ssh",
    host_workspace: bool = False,
    extra_profiles: Sequence[str] = (),
    excluded_profiles: Sequence[str] = (),
    profiles: Sequence[str] | None = None,
    inference_mode: str = "local-only",
    local_endpoint: str | None = None,
) -> ScaffoldResult:
    """Create reviewed project-owned sandbox configuration without overwriting."""
    service = _service(Path(catalog_root).resolve())
    return service.scaffold_project(
        project_root,
        name=name,
        template=template,
        connection=connection,
        host_workspace=host_workspace,
        extra_profiles=extra_profiles,
        excluded_profiles=excluded_profiles,
        profiles=profiles,
        inference_mode=inference_mode,
        local_endpoint=local_endpoint,
    )


__all__ = [
    "DEFAULT_LOCAL_ENDPOINT",
    "LOCAL_DEFAULT_PROFILES",
    "_LOCAL_DEFAULT_PROFILES",
    "InitSelection",
    "ScaffoldResult",
    "TemplateMatch",
    "_InitSelection",
    "_interactive_available",
    "_interactive_selection",
    "_pattern_matches",
    "_profile_options",
    "_prompt_choice",
    "_read_prompt",
    "_select_choice",
    "_starter_environment",
    "_template_description",
    "_template_options",
    "derive_project_name",
    "detect_template",
    "format_profile_list",
    "format_scaffold",
    "format_template_list",
    "main",
    "match_templates",
    "scaffold_project",
    "starter_environment",
    "starter_manifest",
    "starter_profiles",
    "tui",
    "validate_starter_profiles",
]
