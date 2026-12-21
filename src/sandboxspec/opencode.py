"""Compatibility shim for legacy OpenCode composition and guest helpers.

Pure merge, matching, scanning and validation rules live in
:mod:`sandboxspec.domain.opencode`; file composition and writing live in
:mod:`sandboxspec.adapters.opencode_store`; guest deploy/session commands live
in :mod:`sandboxspec.adapters.sbx_guest`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from sandboxspec import config
from sandboxspec.adapters import opencode_store
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.opencode_store import OpenCodeStore
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.domain.errors import SecurityBlock
from sandboxspec.domain.opencode import (
    find_local_provider_base_urls,
    managed_config_matches,
    merge_json,
    prepare_composed_config,
    resolve_settings_strings,
    scan_for_secrets,
    validate_config_document,
    validate_config_reference,
)
from sandboxspec.domain.templates import GuestCommandResult

_find_local_provider_base_urls = find_local_provider_base_urls
_resolve_settings_strings = resolve_settings_strings
_scan_for_secrets = scan_for_secrets


def compose_config(
    repo_root: str | Path,
    files: Sequence[str],
    *,
    local_endpoint: str | None = None,
    inference_mode: str,
    project_root: str | Path | None = None,
    variables: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Compose and validate native OpenCode JSON files.

    Provider ``settings`` string values may use strict ``${NAME}`` variables
    resolved from the project sbxenv mapping before validation.
    """
    root = Path(repo_root)
    repository = CatalogRepository(root, settings=config.current_settings())
    return OpenCodeStore(repository).compose_config(
        files,
        local_endpoint=local_endpoint,
        inference_mode=inference_mode,
        project_root=project_root,
        variables=variables,
    )


def write_composed_config(path: str | Path, composed: Mapping[str, Any]) -> Path:
    """Write a private composed OpenCode JSON file."""
    return opencode_store.write_composed_config(path, composed)


def deploy_config(
    runner: Runner,
    sandbox: str,
    composed_path: str | Path,
    *,
    confirmed: bool,
) -> GuestCommandResult:
    """Merge, deploy and ownership-normalize guest OpenCode JSON."""
    if not confirmed:
        raise SecurityBlock("explicit confirmation is required before deploying OpenCode config")
    return SbxGuestGateway(runner).deploy_opencode_config(sandbox, composed_path)


def list_sessions(runner: Runner, sandbox: str, directory: str) -> list[str]:
    """List native OpenCode session IDs for a workspace."""
    return SbxGuestGateway(runner).list_sessions(sandbox, directory)


def export_sessions(
    runner: Runner,
    sandbox: str,
    directory: str,
    destination: str | Path,
) -> list[str]:
    """Export native OpenCode sessions into a private directory."""
    return SbxGuestGateway(runner).export_sessions(sandbox, directory, destination)


__all__ = [
    "_find_local_provider_base_urls",
    "_resolve_settings_strings",
    "_scan_for_secrets",
    "compose_config",
    "deploy_config",
    "export_sessions",
    "find_local_provider_base_urls",
    "list_sessions",
    "managed_config_matches",
    "merge_json",
    "prepare_composed_config",
    "resolve_settings_strings",
    "scan_for_secrets",
    "validate_config_document",
    "validate_config_reference",
    "write_composed_config",
]
