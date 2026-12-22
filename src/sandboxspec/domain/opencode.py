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


def _merge_mappings(
    base: dict[object, object],
    override: dict[object, object],
) -> dict[object, object]:
    merged = dict(base)
    for key, value in override.items():
        if key in merged:
            merged[key] = merge_json(merged[key], value)
        else:
            merged[key] = value
    return merged


def merge_json(base: object, override: object) -> object:
    """Recursively merge JSON objects while arrays and scalars replace."""
    if isinstance(base, dict) and isinstance(override, dict):
        return _merge_mappings(
            cast("dict[object, object]", base),
            cast("dict[object, object]", override),
        )
    return override


_MismatchItem = tuple[object, object, str] | str


def managed_config_matches(desired: object, actual: object) -> list[str]:
    """Return mismatches for reviewed keys; extra native keys are preserved."""
    mismatches: list[str] = []
    _collect_mismatches(desired, actual, "$", mismatches)
    return mismatches


def _mismatch_children(
    expected: dict[object, object],
    observed: dict[object, object],
    path: str,
) -> list[_MismatchItem]:
    children: list[_MismatchItem] = []
    for key, value in expected.items():
        child_path = f"{path}.{key}"
        if key in observed:
            children.append((value, observed[key], child_path))
        else:
            children.append(f"{child_path}: missing")
    return children


def _expand_object_mismatch(
    expected: object,
    observed: object,
    path: str,
    stack: list[_MismatchItem],
    mismatches: list[str],
) -> None:
    if not isinstance(observed, dict):
        mismatches.append(f"{path}: expected object")
        return
    children = _mismatch_children(
        cast("dict[object, object]", expected),
        cast("dict[object, object]", observed),
        path,
    )
    stack.extend(reversed(children))


def _scalar_mismatch_message(expected: object, observed: object, path: str) -> str | None:
    if type(expected) is not type(observed) or expected != observed:
        return f"{path}: expected {expected!r}, observed {observed!r}"
    return None


def _process_mismatch_item(
    expected: object,
    observed: object,
    path: str,
    stack: list[_MismatchItem],
    mismatches: list[str],
) -> None:
    if isinstance(expected, dict):
        _expand_object_mismatch(expected, observed, path, stack, mismatches)
        return
    if isinstance(expected, list):
        if expected != observed:
            mismatches.append(f"{path}: list differs")
        return
    message = _scalar_mismatch_message(expected, observed, path)
    if message is not None:
        mismatches.append(message)


def _collect_mismatches(
    expected: object,
    observed: object,
    path: str,
    mismatches: list[str],
) -> None:
    stack: list[_MismatchItem] = [(expected, observed, path)]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            mismatches.append(item)
            continue
        expected_value, observed_value, item_path = item
        _process_mismatch_item(expected_value, observed_value, item_path, stack, mismatches)


def _push_provider_children(
    stack: list[tuple[object, object, tuple[str, ...]]],
    node: object,
    path: tuple[str, ...],
) -> None:
    if isinstance(node, dict):
        items = cast("dict[object, object]", node).items()
        stack.extend((key, value, path) for key, value in reversed(list(items)))
    elif isinstance(node, list):
        values = cast("list[object]", node)
        stack.extend((index, value, path) for index, value in reversed(list(enumerate(values))))


def _provider_base_url_match(key: object, value: object, path: tuple[str, ...]) -> str | None:
    if key == "baseURL" and isinstance(value, str) and path and path[-1] == "settings":
        return value
    return None


def find_local_provider_base_urls(
    node: object,
    path: tuple[str, ...] = (),
) -> list[tuple[tuple[str, ...], str]]:
    """Collect ``baseURL`` strings inside provider ``settings`` blocks in order."""
    result: list[tuple[tuple[str, ...], str]] = []
    stack: list[tuple[object, object, tuple[str, ...]]] = []
    _push_provider_children(stack, node, path)
    while stack:
        key, value, current_path = stack.pop()
        base_url = _provider_base_url_match(key, value, current_path)
        if base_url is not None:
            result.append((current_path, base_url))
        _push_provider_children(stack, value, (*current_path, str(key)))
    return result


def _resolve_settings_string(
    value: str,
    variables: Mapping[str, str] | None,
    where: str,
) -> str:
    if "${" not in value:
        return value
    return resolve_string(value, variables or {}, where)


def resolve_settings_strings(
    value: object,
    variables: Mapping[str, str] | None,
    where: str,
) -> object:
    """Resolve strict ``${NAME}`` placeholders inside nested provider settings."""
    if isinstance(value, str):
        return _resolve_settings_string(value, variables, where)
    if isinstance(value, dict):
        return {
            key: resolve_settings_strings(child, variables, f"{where}.{key}")
            for key, child in cast("dict[object, object]", value).items()
        }
    if isinstance(value, list):
        return [
            resolve_settings_strings(child, variables, f"{where}[{index}]")
            for index, child in enumerate(cast("list[object]", value))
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
        if not isinstance(provider, dict) or "settings" not in provider:
            continue
        provider_map = cast("dict[object, object]", provider)
        provider_map["settings"] = resolve_settings_strings(
            provider_map["settings"],
            variables,
            f"providers.{provider_name}.settings",
        )


def _assert_local_model(composed: Mapping[str, object]) -> None:
    model = composed.get("model")
    if not isinstance(model, str) or not model.startswith("local/"):
        raise SecurityBlock(
            "local-only projects must select a model under the native 'local' provider"
        )


def _assert_local_base_urls(
    local_base_urls: list[tuple[tuple[str, ...], str]],
    local_endpoint: str | None,
) -> None:
    if not local_base_urls:
        raise SecurityBlock("local-only project has no native local provider baseURL")
    for path, value in local_base_urls:
        if value != local_endpoint:
            raise SecurityBlock(
                "local inference endpoint in OpenCode JSON disagrees with project "
                "inference.local.endpoint: "
                f"{'.'.join(path)} = {value!r} != {local_endpoint!r}"
            )


def _validate_local_only_config(
    composed: Mapping[str, object],
    local_endpoint: str | None,
) -> None:
    local_base_urls = find_local_provider_base_urls(composed)
    if not local_endpoint:
        raise SecurityBlock("local-only project has no project inference.local.endpoint")
    _assert_local_model(composed)
    _assert_local_base_urls(local_base_urls, local_endpoint)
