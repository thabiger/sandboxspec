"""Pure scaffold rules: detection models, starter profiles and manifest shape.

Safety note: these rules validate project names, profile selections, inference
endpoints and the reviewed project-owned manifest shape without performing I/O;
catalog resolution and file writes live in services and adapters.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from sandboxspec.domain import values, variables
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.operations import (
    TemplateLayerPresence,
    WorkspaceMountMode,
)
from sandboxspec.domain.project import normalize_inference_endpoint

LOCAL_DEFAULT_PROFILES = ("local-llm", "local-only")
DEFAULT_LOCAL_ENDPOINT = "http://127.0.0.1:11434/v1"
DEFAULT_LLM_ENDPOINT_VAR = "LLM_ENDPOINT"
DEFAULT_LLM_ENDPOINT_TEMPLATE = f"${{{DEFAULT_LLM_ENDPOINT_VAR}}}"

_ENDPOINT_WHERE = "project.inference.local.endpoint"


@dataclass(frozen=True)
class ScaffoldResult:
    """Files created by project-owned sandbox scaffolding."""

    project_root: Path
    project_name: str
    template: str
    profiles: tuple[str, ...]
    manifest: Path
    environment_file: Path
    workspace_mount: str = "none"
    inference_mode: str = "local-only"
    local_endpoint: str | None = None
    # Referenced endpoint variables that init could not seed into the new sbxenv layer.
    unseeded_variables: tuple[str, ...] = ()


@dataclass(frozen=True)
class TemplateMatch:
    """A template whose detection patterns matched the project."""

    name: str
    source: str
    priority: int
    matched: tuple[str, ...]


@dataclass(frozen=True)
class InitSelection:
    """Selections gathered by the interactive init helper."""

    template: str
    profiles: tuple[str, ...]
    connection: str
    host_workspace: bool
    inference_mode: str = "local-only"


@dataclass(frozen=True)
class TemplateListingRow:
    """One formatted template listing row without presentation text."""

    name: str
    source: str
    replaces: str | None
    description: str = ""
    detect_text: str = ""
    error: str | None = None


@dataclass(frozen=True)
class ProfileListingRow:
    """One formatted profile listing row without presentation text."""

    name: str
    source: str
    replaces: str | None
    description: str = ""
    error: str | None = None
    default_for_local_inference: bool = False


def derive_project_name(directory: str | Path) -> str:
    """Derive a valid project name from a directory name."""
    raw = Path(directory).resolve().name.lower()
    name = re.sub(r"[^a-z0-9-]+", "-", raw)
    name = re.sub(r"-{2,}", "-", name).strip("-")
    if not name:
        raise ConfigError("cannot derive a project name from this directory; pass --name")
    try:
        return values.validate_project_name(name[:48].strip("-"))
    except ConfigError as exc:
        raise ConfigError(f"cannot derive a valid project name from {raw!r}; pass --name") from exc


def sort_template_matches(matches: Sequence[TemplateMatch]) -> list[TemplateMatch]:
    """Return template matches sorted by descending priority then template name."""
    return sorted(matches, key=lambda item: (-item.priority, item.name))


def top_template_matches(matches: Sequence[TemplateMatch]) -> list[TemplateMatch]:
    """Return the template matches sharing the highest priority."""
    if not matches:
        return []
    top_priority = matches[0].priority
    return [item for item in matches if item.priority == top_priority]


def describe_template_matches(matches: Sequence[TemplateMatch]) -> str:
    """Return the comma-separated matched template names and patterns summary."""
    return ", ".join(f"{item.name} ({', '.join(item.matched)})" for item in matches)


def select_template_match(matches: Sequence[TemplateMatch]) -> str:
    """Return the unique highest-priority template name or raise on a tie."""
    top = top_template_matches(matches)
    if len(top) == 1:
        return top[0].name
    described = describe_template_matches(top)
    raise ConfigError(
        f"multiple templates match this project: {described}; pass --template NAME or "
        "use --interactive"
    )


def validate_connection(connection: str) -> str:
    """Validate the OpenCode connection strategy selected for init."""
    if connection not in {"desktop-ssh", "managed-server"}:
        raise ConfigError("connection must be desktop-ssh or managed-server")
    return connection


def validate_inference_mode(inference_mode: str) -> str:
    """Validate the inference composition mode selected for init."""
    if inference_mode not in {"local-only", "hosted"}:
        raise ConfigError("inference mode must be local-only or hosted")
    return inference_mode


@dataclass(frozen=True)
class StarterEnvironmentRequest:
    """Inputs for building the project-owned native environment layer data.

    Args:
        name: Validated project and sandbox name written into the layer.
        workspace_mount: Mountless default or explicit host workspace contract.
        environment: Optional sbxenv ``env:`` entries seeded for the project.
    """

    name: str
    workspace_mount: WorkspaceMountMode = WorkspaceMountMode.NONE
    environment: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class WorkspaceBlockRequest:
    """Inputs for building the starter manifest workspace block.

    Args:
        name: Validated project name used for the mountless guest directory.
        workspace_mount: Mountless default or explicit host workspace contract.
    """

    name: str
    workspace_mount: WorkspaceMountMode = WorkspaceMountMode.NONE


@dataclass(frozen=True)
class EnvironmentFilesRequest:
    """Inputs for ordered environment layer references in a starter manifest.

    Args:
        name: Project name of the final project-owned layer.
        template: Catalog template name.
        template_layer: Whether the template has a dedicated native layer.
    """

    name: str
    template: str
    template_layer: TemplateLayerPresence = TemplateLayerPresence.ABSENT


@dataclass(frozen=True)
class StarterProfileRequest:
    """Inputs for deriving the reviewed starter profile set.

    Args:
        template_name: Template whose recommendations seed the profile set.
        recommended_profiles: Ordered template-recommended profiles.
        extra_profiles: Additional profiles appended after recommendations.
        excluded_profiles: Recommended or local-default profiles to omit.
        inference_mode: ``local-only`` or ``hosted`` inference composition mode.
    """

    template_name: str
    recommended_profiles: Sequence[str] = ()
    extra_profiles: Sequence[str] = ()
    excluded_profiles: Sequence[str] = ()
    inference_mode: str = "local-only"


@dataclass(frozen=True)
class ProfileSelectionRequest:
    """Inputs for validating an explicit starter profile selection.

    Args:
        profiles: Explicit profile names to validate and deduplicate.
        inference_mode: ``local-only`` or ``hosted`` inference composition mode.
    """

    profiles: Sequence[str]
    inference_mode: str = "local-only"


@dataclass(frozen=True)
class StarterManifestSpec:
    """Inputs for building the project-owned starter composition manifest.

    Args:
        name: Validated project and sandbox name.
        template: Validated catalog template name.
        profiles: Ordered reviewed starter profiles.
        connection: OpenCode connection strategy (``desktop-ssh`` or ``managed-server``).
        workspace_mount: Mountless default or explicit host workspace contract.
        inference_mode: ``local-only`` or ``hosted`` inference composition mode.
        local_endpoint: Optional local inference endpoint URL or variable reference.
        template_layer: Whether the template has a dedicated native layer.
    """

    name: str
    template: str
    profiles: Sequence[str]
    connection: str = "desktop-ssh"
    workspace_mount: WorkspaceMountMode = WorkspaceMountMode.NONE
    inference_mode: str = "local-only"
    local_endpoint: str | None = None
    template_layer: TemplateLayerPresence = TemplateLayerPresence.ABSENT


def starter_environment(request: StarterEnvironmentRequest) -> dict[str, object]:
    """Return the schema-1 native environment layer data for a scaffolded project.

    Args:
        request: Project name and reviewed workspace mount mode.

    Returns:
        Native environment document with legacy keys in stable order.
    """
    data: dict[str, object] = {
        "schemaVersion": "1",
        "name": request.name,
        "agent": "opencode",
    }
    if request.workspace_mount is WorkspaceMountMode.HOST:
        data["workspace"] = ".."
    if request.environment:
        data["env"] = dict(request.environment)
    return data


def _apply_excluded_profiles(
    profiles: list[str],
    excluded_profiles: Sequence[str],
    template_name: str,
) -> list[str]:
    result = list(profiles)
    for name in excluded_profiles:
        if name not in result and name not in LOCAL_DEFAULT_PROFILES:
            raise ConfigError(f"profile {name!r} is not recommended by template {template_name!r}")
        result = [item for item in result if item != name]
    return result


def _apply_extra_profiles(profiles: list[str], extra_profiles: Sequence[str]) -> list[str]:
    result = list(profiles)
    for name in extra_profiles:
        if name not in result:
            result.append(name)
    return result


def _apply_local_defaults(profiles: list[str], excluded: set[str]) -> list[str]:
    result = list(profiles)
    for name in LOCAL_DEFAULT_PROFILES:
        if name not in excluded and name not in result:
            result.append(name)
    return result


def _require_local_only_profile(profiles: Sequence[str], inference_mode: str) -> None:
    if inference_mode == "local-only" and "local-only" not in profiles:
        raise ConfigError(
            "local-only inference requires the 'local-only' profile; "
            "use --inference hosted for external providers"
        )


def derive_starter_profiles(request: StarterProfileRequest) -> list[str]:
    """Build the reviewed starter profile set for a template and inference mode.

    Args:
        request: Template recommendation context, profile adjustments and mode.

    Returns:
        Ordered starter profile names after validation.

    Raises:
        ConfigError: The inference mode or excluded profile is invalid, or a
            local-only selection omits the required ``local-only`` profile.
    """
    validate_inference_mode(request.inference_mode)
    excluded = set(request.excluded_profiles)
    profiles = _apply_excluded_profiles(
        list(request.recommended_profiles), request.excluded_profiles, request.template_name
    )
    profiles = _apply_extra_profiles(profiles, request.extra_profiles)
    if request.inference_mode == "local-only":
        profiles = _apply_local_defaults(profiles, excluded)
    _require_local_only_profile(profiles, request.inference_mode)
    return profiles


def validate_profile_selection(request: ProfileSelectionRequest) -> list[str]:
    """Validate and deduplicate an explicit starter profile selection.

    Args:
        request: Explicit profile names and the selected inference mode.

    Returns:
        Deduplicated profile names in first-seen order.

    Raises:
        ConfigError: The selection is empty, the mode is invalid or local-only
            inference omits the required ``local-only`` profile.
    """
    validate_inference_mode(request.inference_mode)
    ordered = list(dict.fromkeys(request.profiles))
    if not ordered:
        raise ConfigError("starter profile selection may not be empty")
    _require_local_only_profile(ordered, request.inference_mode)
    return ordered


def _validate_local_endpoint(endpoint: str) -> None:
    if "${" in endpoint:
        variables.validate_template(endpoint, _ENDPOINT_WHERE)
    else:
        normalize_inference_endpoint(endpoint, _ENDPOINT_WHERE)


def starter_endpoint_value(local_endpoint: str | None, inference_mode: str) -> str | None:
    """Return the manifest endpoint value written for a starter project."""
    if local_endpoint is not None:
        return local_endpoint
    if inference_mode == "local-only":
        return DEFAULT_LLM_ENDPOINT_TEMPLATE
    return None


def starter_environment_variables(
    local_endpoint: str | None, inference_mode: str
) -> dict[str, str]:
    """Return sbxenv ``env:`` entries seeded for the starter endpoint."""
    if starter_endpoint_value(local_endpoint, inference_mode) == DEFAULT_LLM_ENDPOINT_TEMPLATE:
        return {DEFAULT_LLM_ENDPOINT_VAR: DEFAULT_LOCAL_ENDPOINT}
    return {}


def unseeded_endpoint_variables(local_endpoint: str | None, inference_mode: str) -> tuple[str, ...]:
    """Return referenced endpoint variables that init did not seed."""
    endpoint = starter_endpoint_value(local_endpoint, inference_mode)
    if endpoint is None or "${" not in endpoint:
        return ()
    seeded = starter_environment_variables(local_endpoint, inference_mode)
    names = variables.validate_template(endpoint, _ENDPOINT_WHERE)
    return tuple(name for name in names if name not in seeded)


def _local_inference_block(
    local_endpoint: str | None,
) -> tuple[dict[str, object], list[str]]:
    endpoint = local_endpoint if local_endpoint is not None else DEFAULT_LLM_ENDPOINT_TEMPLATE
    _validate_local_endpoint(endpoint)
    block: dict[str, object] = {
        "mode": "local-only",
        "allow_hosted_data_transfer": False,
        "local": {"endpoint": endpoint, "model_id": None},
    }
    return block, ["catalog:opencode/base.json", "catalog:opencode/local.json"]


def _hosted_inference_block(
    local_endpoint: str | None,
) -> tuple[dict[str, object], list[str]]:
    block: dict[str, object] = {"mode": "hosted", "allow_hosted_data_transfer": True}
    if local_endpoint is not None:
        _validate_local_endpoint(local_endpoint)
        block["local"] = {"endpoint": local_endpoint, "model_id": None}
    return block, ["catalog:opencode/base.json"]


def build_inference_block(
    profiles: Sequence[str],
    *,
    inference_mode: str = "local-only",
    local_endpoint: str | None = None,
) -> tuple[dict[str, object], list[str]]:
    """Build the manifest inference block and ordered OpenCode file references."""
    validate_inference_mode(inference_mode)
    if inference_mode == "hosted" and "local-llm" in profiles and local_endpoint is None:
        raise ConfigError("profile 'local-llm' requires --llm-endpoint in hosted mode")
    if inference_mode == "local-only":
        return _local_inference_block(local_endpoint)
    return _hosted_inference_block(local_endpoint)


def build_workspace_block(request: WorkspaceBlockRequest) -> dict[str, object]:
    """Build the manifest workspace block for host or mountless layout.

    Args:
        request: Project name and reviewed workspace mount mode.

    Returns:
        Workspace mapping using host-existing or mountless-init semantics.
    """
    if request.workspace_mount is WorkspaceMountMode.HOST:
        return {"mount": "host", "git": {"mode": "existing"}}
    return {
        "directory": f"/home/agent/workspace/{request.name}",
        "git": {"mode": "init", "branch": "main"},
    }


def build_environment_files(request: EnvironmentFilesRequest) -> list[str]:
    """Build ordered environment layer references for a scaffolded project.

    Args:
        request: Project name, template name and template layer presence.

    Returns:
        Ordered catalog/project environment layer references.
    """
    files = ["catalog:environments/base.sbxenv.yaml"]
    if request.template != "base" and request.template_layer is TemplateLayerPresence.PRESENT:
        files.append(f"catalog:environments/{request.template}.sbxenv.yaml")
    files.append(f"{request.name}.sbxenv.yaml")
    return files


def build_starter_manifest(request: StarterManifestSpec) -> dict[str, object]:
    """Build the project-owned composition manifest for a starter.

    Args:
        request: Validated starter identity, profiles, connection, workspace,
            inference and template layer options.

    Returns:
        Manifest mapping preserving the legacy key order and values.

    Raises:
        ConfigError: Connection, inference mode, profiles, endpoint or
            template-profile composition is invalid.
    """
    validate_connection(request.connection)
    validate_inference_mode(request.inference_mode)
    inference_block, opencode_files = build_inference_block(
        request.profiles,
        inference_mode=request.inference_mode,
        local_endpoint=request.local_endpoint,
    )
    return {
        "schema_version": 1,
        "name": request.name,
        "environment": {
            "files": build_environment_files(
                EnvironmentFilesRequest(
                    name=request.name,
                    template=request.template,
                    template_layer=request.template_layer,
                )
            )
        },
        "template": request.template,
        "network": {
            "profiles": list(request.profiles),
            "additional_profiles": [],
            "allow": [],
            "deny": [],
        },
        "workspace": build_workspace_block(
            WorkspaceBlockRequest(
                name=request.name,
                workspace_mount=request.workspace_mount,
            )
        ),
        "opencode": {
            "files": opencode_files,
            "connection": request.connection,
        },
        "inference": inference_block,
        "secrets": {"references": []},
        "backup": {"sessions": True, "databases": []},
    }
