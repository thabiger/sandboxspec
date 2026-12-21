"""Pure OpenCode JSON merge, matching, variable and validation rules.

Safety note: credential scanning deliberately checks token shapes only;
file and guest I/O live in adapter modules.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import cast

from sandboxspec.domain.errors import SecurityBlock
from sandboxspec.domain.secrets import contains_token_shape
from sandboxspec.domain.variables import resolve_string


def merge_json(base: object, override: object) -> object:
    """Recursively merge JSON objects while arrays and scalars replace."""
    if isinstance(base, dict) and isinstance(override, dict):
        base_map = cast("dict[object, object]", base)
        override_map = cast("dict[object, object]", override)
        merged = dict(base_map)
        for key, value in override_map.items():
            if key in merged:
                merged[key] = merge_json(merged[key], value)
            else:
                merged[key] = value
        return merged
    return override


def managed_config_matches(desired: object, actual: object) -> list[str]:
    """Return mismatches for reviewed keys; extra native keys are preserved."""
    mismatches: list[str] = []
    _collect_mismatches(desired, actual, "$", mismatches)
    return mismatches


def _collect_mismatches(
    expected: object,
    observed: object,
    path: str,
    mismatches: list[str],
) -> None:
    if isinstance(expected, dict):
        _collect_object_mismatches(
            cast("dict[object, object]", expected), observed, path, mismatches
        )
        return
    if isinstance(expected, list):
        if expected != observed:
            mismatches.append(f"{path}: list differs")
        return
    if type(expected) is not type(observed) or expected != observed:
        mismatches.append(f"{path}: expected {expected!r}, observed {observed!r}")


def _collect_object_mismatches(
    expected: dict[object, object],
    observed: object,
    path: str,
    mismatches: list[str],
) -> None:
    if not isinstance(observed, dict):
        mismatches.append(f"{path}: expected object")
        return
    observed_map = cast("dict[object, object]", observed)
    for key, value in expected.items():
        child_path = f"{path}.{key}"
        if key not in observed_map:
            mismatches.append(f"{child_path}: missing")
        else:
            _collect_mismatches(value, observed_map[key], child_path, mismatches)


def find_local_provider_base_urls(
    node: object,
    path: tuple[str, ...] = (),
) -> list[tuple[tuple[str, ...], str]]:
    """Collect ``baseURL`` strings inside provider ``settings`` blocks in order."""
    result: list[tuple[tuple[str, ...], str]] = []
    _collect_provider_base_urls(node, path, result)
    return result


def _collect_provider_base_urls(
    node: object,
    path: tuple[str, ...],
    result: list[tuple[tuple[str, ...], str]],
) -> None:
    if isinstance(node, dict):
        _collect_mapping_base_urls(cast("dict[object, object]", node), path, result)
    elif isinstance(node, list):
        for index, value in enumerate(cast("list[object]", node)):
            _collect_provider_base_urls(value, (*path, str(index)), result)


def _collect_mapping_base_urls(
    node: dict[object, object],
    path: tuple[str, ...],
    result: list[tuple[tuple[str, ...], str]],
) -> None:
    for key, value in node.items():
        if key == "baseURL" and isinstance(value, str) and path and path[-1] == "settings":
            result.append((path, value))
        _collect_provider_base_urls(value, (*path, str(key)), result)


def resolve_settings_strings(
    value: object,
    variables: Mapping[str, str] | None,
    where: str,
) -> object:
    """Resolve strict ``${NAME}`` placeholders inside nested provider settings."""
    if isinstance(value, str):
        return value if "${" not in value else resolve_string(value, variables or {}, where)
    if isinstance(value, dict):
        mapping = cast("dict[object, object]", value)
        return {
            key: resolve_settings_strings(child, variables, f"{where}.{key}")
            for key, child in mapping.items()
        }
    if isinstance(value, list):
        items = cast("list[object]", value)
        return [
            resolve_settings_strings(child, variables, f"{where}[{index}]")
            for index, child in enumerate(items)
        ]
    return value


def scan_for_secrets(text: str, where: str) -> None:
    """Reject credential token shapes in raw native OpenCode config text."""
    # OpenCode scanning deliberately checks token shapes
    # only and omits private-key markers (see domain.secrets.contains_token_shape).
    if contains_token_shape(text):
        raise SecurityBlock(f"credential-shaped value in native OpenCode config: {where}")


def validate_config_reference(suffix: str, reference: str) -> None:
    """Reject OpenCode configuration formats unsupported in this release."""
    if suffix == ".jsonc":
        raise SecurityBlock(
            f"JSONC is not enabled in this release without a native parser: {reference}"
        )


def validate_config_document(document: object, reference: str) -> dict[str, object]:
    """Return a parsed OpenCode JSON document as an object or reject other shapes."""
    if not isinstance(document, dict):
        raise SecurityBlock(f"OpenCode config must be a JSON object: {reference}")
    return cast("dict[str, object]", document)


def prepare_composed_config(
    composed: object,
    *,
    local_endpoint: str | None = None,
    inference_mode: str,
    variables: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Resolve provider settings variables and validate composed OpenCode config.

    Provider ``settings`` string values may use strict ``${NAME}`` variables
    resolved from the project sbxenv mapping before local-only validation.
    """
    if not isinstance(composed, dict):
        raise SecurityBlock("composed OpenCode config is not an object")
    config = cast("dict[str, object]", composed)
    _resolve_provider_settings(config, variables)
    if inference_mode == "local-only":
        _validate_local_only_config(config, local_endpoint)
    return config


def _resolve_provider_settings(
    composed: dict[str, object],
    variables: Mapping[str, str] | None,
) -> None:
    providers = composed.get("providers")
    if not isinstance(providers, dict):
        return
    for provider_name, provider in cast("dict[object, object]", providers).items():
        if isinstance(provider, dict) and "settings" in provider:
            provider_map = cast("dict[object, object]", provider)
            provider_map["settings"] = resolve_settings_strings(
                provider_map["settings"],
                variables,
                f"providers.{provider_name}.settings",
            )


def _validate_local_only_config(
    composed: Mapping[str, object],
    local_endpoint: str | None,
) -> None:
    local_base_urls = find_local_provider_base_urls(composed)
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
