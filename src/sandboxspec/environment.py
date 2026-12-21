"""Compatibility shim for native environment domain rules and the ``sbx env`` adapter.

Pure findings, models, workspace assertions and declarations live in
:mod:`sandboxspec.domain.environment`; native commands, JSON parsing and file
loading live in :mod:`sandboxspec.adapters.sbx_environment`. Legacy imports and
signatures keep working here.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sandboxspec import config
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.domain.environment import (
    LOOPBACK_HOSTS,
    MAX_PORT,
    MIN_PORT,
    PORT_PROTOCOLS,
    SECRET_LIKE_RE,
    NativeEnvFile,
    SandboxInfo,
    _as_list,
    _as_mapping,
    _assert_host_workspace,
    _collect_env_findings,
    _collect_port_and_mcp_findings,
    _collect_port_findings,
    _collect_registry_findings,
    _collect_sandbox_options_findings,
    _collect_secrets_findings,
    _mount_entry_matches,
    _normalize_workspace_value,
    _validate_host_workspace_declaration,
    assert_mountless,
    assert_project_identity,
    assert_workspace_contract,
    collect_variables,
    composition_hashes,
    declared_kits,
    validate_native_environment,
)
from sandboxspec.domain.errors import (
    CapabilityError,
    ConfigError,
    ConflictError,
    RuntimeFailure,
    SecurityBlock,
)
from sandboxspec.domain.guardrails import GuardrailFinding, apply_findings, validate_mode
from sandboxspec.domain.project import ProjectSpec, WorkspaceContract
from sandboxspec.domain.secrets import redact_text


def load_native_env(
    repo_root: str | Path,
    reference: str,
    *,
    mode: str = "enforced",
    project_root: str | Path | None = None,
    host_root: str | Path | None = None,
) -> NativeEnvFile:
    """Load and validate one native environment file for a guardrail mode."""
    validated_mode = validate_mode(mode)
    repository = CatalogRepository(Path(repo_root), settings=config.current_settings())
    gateway = SbxEnvironmentGateway(catalog=repository)
    return gateway.load_native_env(
        reference,
        mode=validated_mode,
        project_root=project_root,
        host_root=host_root,
    )


def load_composition(
    repo_root: str | Path,
    project: ProjectSpec,
    *,
    project_root: str | Path | None = None,
) -> list[NativeEnvFile]:
    """Load ordered project environment layers using the project workspace contract."""
    validate_mode(project.security.mode, "project.security.mode")
    repository = CatalogRepository(Path(repo_root), settings=config.current_settings())
    gateway = SbxEnvironmentGateway(catalog=repository)
    return gateway.load_composition(project, project_root=project_root)


def plan_environment(
    runner: Runner,
    files: Sequence[NativeEnvFile],
    name: str,
) -> tuple[list[str], str]:
    """Run the read-only native environment plan for explicit files."""
    return SbxEnvironmentGateway(runner).plan_environment(files, name)


def plan_create(
    runner: Runner,
    files: Sequence[NativeEnvFile],
    name: str,
) -> tuple[list[str], str]:
    """Return the native environment plan command and redacted output."""
    return plan_environment(runner, files, name)


def list_sandboxes(runner: Runner) -> list[dict[str, Any]]:
    """List native sandboxes as parsed JSON records."""
    return SbxEnvironmentGateway(runner).list_sandboxes()


def find_sandbox(runner: Runner, name: str) -> dict[str, Any] | None:
    """Return a named native sandbox record, or None."""
    return SbxEnvironmentGateway(runner).find_sandbox(name)


def inspect_sandbox(runner: Runner, name: str) -> SandboxInfo:
    """Inspect a native sandbox and parse its security-relevant fields."""
    return SbxEnvironmentGateway(runner).inspect_sandbox(name)


def create_environment(
    runner: Runner,
    files: Sequence[NativeEnvFile],
    name: str,
    *,
    confirmed: bool,
    native_plan_approved: bool = False,
    mode: str = "enforced",
    workspace: WorkspaceContract | None = None,
) -> list[GuardrailFinding]:
    """Create a reviewed native environment while preserving native approval."""
    return SbxEnvironmentGateway(runner).create_environment(
        files,
        name,
        confirmed=confirmed,
        native_plan_approved=native_plan_approved,
        mode=mode,
        workspace=workspace,
    )


def remove_environment(
    runner: Runner,
    files: Sequence[NativeEnvFile],
    name: str,
    *,
    confirmed: bool,
) -> None:
    """Stop and remove a native environment with explicit confirmation."""
    SbxEnvironmentGateway(runner).remove_environment(files, name, confirmed=confirmed)


__all__ = [
    "LOOPBACK_HOSTS",
    "MAX_PORT",
    "MIN_PORT",
    "PORT_PROTOCOLS",
    "SECRET_LIKE_RE",
    "CapabilityError",
    "ConfigError",
    "ConflictError",
    "GuardrailFinding",
    "NativeEnvFile",
    "ProjectSpec",
    "Runner",
    "RuntimeFailure",
    "SandboxInfo",
    "SbxEnvironmentGateway",
    "SecurityBlock",
    "WorkspaceContract",
    "_as_list",
    "_as_mapping",
    "_assert_host_workspace",
    "_collect_env_findings",
    "_collect_port_and_mcp_findings",
    "_collect_port_findings",
    "_collect_registry_findings",
    "_collect_sandbox_options_findings",
    "_collect_secrets_findings",
    "_mount_entry_matches",
    "_normalize_workspace_value",
    "_validate_host_workspace_declaration",
    "apply_findings",
    "assert_mountless",
    "assert_project_identity",
    "assert_workspace_contract",
    "collect_variables",
    "composition_hashes",
    "create_environment",
    "declared_kits",
    "find_sandbox",
    "inspect_sandbox",
    "list_sandboxes",
    "load_composition",
    "load_native_env",
    "plan_create",
    "plan_environment",
    "redact_text",
    "remove_environment",
    "validate_mode",
    "validate_native_environment",
]
