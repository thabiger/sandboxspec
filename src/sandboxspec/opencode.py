"""Native OpenCode JSON composition and guest deployment helpers."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

from sandboxspec import config
from sandboxspec.adapters import catalog_repository, config_files
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.domain import variables as variable_resolver
from sandboxspec.domain.errors import SecurityBlock
from sandboxspec.domain.opencode import merge_json
from sandboxspec.domain.secrets import contains_token_shape
from sandboxspec.domain.templates import GuestCommandResult


def _scan_for_secrets(text: str, where: str) -> None:
    # OpenCode scanning deliberately checks token shapes
    # only and omits private-key markers (see domain.secrets.contains_token_shape).
    if contains_token_shape(text):
        raise SecurityBlock(f"credential-shaped value in native OpenCode config: {where}")


def managed_config_matches(desired: Any, actual: Any) -> list[str]:
    """Return mismatches for reviewed keys; extra native keys are preserved."""
    mismatches: list[str] = []

    def walk(expected: Any, observed: Any, path: str) -> None:
        if isinstance(expected, dict):
            if not isinstance(observed, dict):
                mismatches.append(f"{path}: expected object")
                return
            for key, value in expected.items():
                if key not in observed:
                    mismatches.append(f"{path}.{key}: missing")
                else:
                    walk(value, observed[key], f"{path}.{key}")
            return
        if isinstance(expected, list):
            if expected != observed:
                mismatches.append(f"{path}: list differs")
            return
        if type(expected) is not type(observed) or expected != observed:
            mismatches.append(f"{path}: expected {expected!r}, observed {observed!r}")

    walk(desired, actual, "$")
    return mismatches


def _find_local_provider_base_urls(
    node: Any, path: tuple[str, ...] = ()
) -> list[tuple[tuple[str, ...], str]]:
    result: list[tuple[tuple[str, ...], str]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "baseURL" and isinstance(value, str) and path and path[-1] == "settings":
                result.append((path, value))
            result.extend(_find_local_provider_base_urls(value, (*path, str(key))))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            result.extend(_find_local_provider_base_urls(value, (*path, str(index))))
    return result


def _resolve_settings_strings(
    value: Any,
    variables: Mapping[str, str] | None,
    where: str,
) -> Any:
    if isinstance(value, str):
        if "${" not in value:
            return value
        return variable_resolver.resolve_string(value, variables or {}, where)
    if isinstance(value, dict):
        return {
            key: _resolve_settings_strings(child, variables, f"{where}.{key}")
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [
            _resolve_settings_strings(child, variables, f"{where}[{index}]")
            for index, child in enumerate(value)
        ]
    return value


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
    repository = catalog_repository.CatalogRepository(root, settings=config.current_settings())
    composed: dict[str, Any] = {}
    for reference in files:
        path = repository.resolve_reference(
            reference,
            project_root=project_root,
            allowed_suffixes=(".json", ".jsonc"),
        )
        text = path.read_text(encoding="utf-8")
        _scan_for_secrets(text, reference)
        if path.suffix == ".jsonc":
            raise SecurityBlock(
                f"JSONC is not enabled in this release without a native parser: {reference}"
            )
        document = config_files.load_json(path)
        if not isinstance(document, dict):
            raise SecurityBlock(f"OpenCode config must be a JSON object: {reference}")
        composed = cast("dict[str, Any]", merge_json(composed, document))
    if not isinstance(composed, dict):
        raise SecurityBlock("composed OpenCode config is not an object")
    providers = composed.get("providers")
    if isinstance(providers, dict):
        for provider_name, provider in providers.items():
            if isinstance(provider, dict) and "settings" in provider:
                provider["settings"] = _resolve_settings_strings(
                    provider["settings"],
                    variables,
                    f"providers.{provider_name}.settings",
                )
    local_base_urls = _find_local_provider_base_urls(composed)
    if inference_mode == "local-only":
        if not local_endpoint:
            raise SecurityBlock("local-only project has no project inference.local.endpoint")
        model = composed.get("model")
        if not isinstance(model, str) or not model.startswith("local/"):
            raise SecurityBlock(
                "local-only projects must select a model under the native 'local' provider"
            )
        if not local_base_urls:
            raise SecurityBlock("local-only project has no native local provider baseURL")
        for path, value in local_base_urls:
            if value != local_endpoint:
                raise SecurityBlock(
                    "local inference endpoint in OpenCode JSON disagrees with project "
                    "inference.local.endpoint: "
                    f"{'.'.join(path)} = {value!r} != {local_endpoint!r}"
                )
    return composed


def write_composed_config(path: str | Path, composed: Mapping[str, Any]) -> Path:
    """Write a private composed OpenCode JSON file."""
    target = Path(path)
    target.write_text(
        json.dumps(composed, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    target.chmod(0o600)
    return target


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
