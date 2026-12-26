"""Safe configuration file loading, path containment and hashing.

Only the repository's small orchestration envelope is parsed strictly. This
adapter rejects duplicate keys, YAML merge keys, non-finite numbers, oversized
or deeply nested documents and repository path escapes before callers inspect
values.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Iterable
from pathlib import Path
from typing import cast

import yaml
import yaml.resolver

from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.operations import ReferenceExistence
from sandboxspec.domain.values import (
    MAX_CONFIG_BYTES,
    MAX_DEPTH,
    MAX_ITEMS,
    _reject_control,
)


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate keys and YAML merge keys."""

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        """Reject YAML merge keys before delegating to the safe loader."""
        for key_node, _value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise ConfigError("YAML merge keys (<<) are not allowed")
        super().flatten_mapping(node)


def _construct_unique_key(loader: _StrictSafeLoader, key_node: yaml.Node) -> str:
    if key_node.tag == "tag:yaml.org,2002:merge":
        raise ConfigError("YAML merge keys (<<) are not allowed")
    key = loader.construct_object(key_node, deep=True)
    if not isinstance(key, str):
        raise ConfigError("YAML mapping keys must be strings")
    return key


def _construct_unique_mapping(loader: _StrictSafeLoader, node: yaml.Node) -> dict[str, object]:
    if not isinstance(node, yaml.MappingNode):
        raise ConfigError("expected a YAML mapping")
    mapping: dict[str, object] = {}
    for key_node, value_node in node.value:
        key = _construct_unique_key(loader, key_node)
        if key in mapping:
            raise ConfigError(f"duplicate YAML key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=True)
    return mapping


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _reject_json_constant(value: str) -> None:
    raise ConfigError(f"non-finite JSON value is not allowed: {value}")


def _unique_json_pairs(pairs: Iterable[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _read_text(path: Path, *, max_bytes: int) -> str:
    if not path.is_file():
        raise ConfigError(f"configuration file not found: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise ConfigError(f"configuration file is too large ({size} bytes): {path}")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"configuration file is not valid UTF-8: {path}") from exc


def _validate_tree_mapping(value: dict[object, object], *, where: str, depth: int) -> None:
    if len(value) > MAX_ITEMS:
        raise ConfigError(f"too many mapping entries at {where}")
    for key, child in value.items():
        if not isinstance(key, str):
            raise ConfigError(f"mapping key is not a string at {where}")
        _reject_control(key, f"{where}.{key}")
        _validate_tree(child, where=f"{where}.{key}", depth=depth + 1)


def _validate_tree_list(value: list[object], *, where: str, depth: int) -> None:
    if len(value) > MAX_ITEMS:
        raise ConfigError(f"too many list entries at {where}")
    for index, child in enumerate(value):
        _validate_tree(child, where=f"{where}[{index}]", depth=depth + 1)


def _validate_tree_float(value: float, where: str) -> None:
    if not math.isfinite(value):
        raise ConfigError(f"non-finite number at {where}")


def _validate_tree_scalar(value: object, where: str) -> None:
    if isinstance(value, float):
        _validate_tree_float(value, where)
        return
    if isinstance(value, str):
        _reject_control(value, where)
        return
    if value is None or isinstance(value, (int, bool)):
        return
    raise ConfigError(f"unsupported configuration value type at {where}: {type(value).__name__}")


def _validate_tree(value: object, *, where: str, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ConfigError(f"configuration nesting is too deep at {where}")
    if isinstance(value, dict):
        _validate_tree_mapping(cast("dict[object, object]", value), where=where, depth=depth)
    elif isinstance(value, list):
        _validate_tree_list(cast("list[object]", value), where=where, depth=depth)
    else:
        _validate_tree_scalar(value, where)


def load_yaml(path: str | Path, *, max_bytes: int = MAX_CONFIG_BYTES) -> dict[str, object]:
    """Load one safe YAML document, rejecting duplicate keys and merge keys."""
    file_path = Path(path)
    text = _read_text(file_path, max_bytes=max_bytes)
    try:
        documents = list(yaml.load_all(text, Loader=_StrictSafeLoader))
    except ConfigError:
        raise
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {file_path}: {exc}") from exc
    if len(documents) != 1:
        raise ConfigError(f"expected exactly one YAML document in {file_path}")
    document = documents[0] if documents[0] is not None else {}
    _validate_tree(document, where=str(file_path))
    if not isinstance(document, dict):
        raise ConfigError(f"top-level YAML value must be a mapping: {file_path}")
    return cast("dict[str, object]", document)


def load_json(path: str | Path, *, max_bytes: int = MAX_CONFIG_BYTES) -> object:
    """Load a JSON document, rejecting duplicate keys and non-finite values."""
    file_path = Path(path)
    text = _read_text(file_path, max_bytes=max_bytes)
    try:
        document = json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_json_constant,
        )
    except ConfigError:
        raise
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {file_path}: {exc}") from exc
    _validate_tree(document, where=str(file_path))
    return document


def _validate_reference_text(reference: object) -> str:
    if not isinstance(reference, str) or not reference:
        raise ConfigError("configuration path must be a non-empty string")
    _reject_control(reference, "path")
    return reference


def _validate_relative_candidate(reference: str) -> Path:
    candidate = Path(reference)
    if candidate.is_absolute():
        raise ConfigError(f"configuration path must be relative to the repository: {reference}")
    if any(part in {"..", ""} for part in candidate.parts):
        raise ConfigError(f"configuration path may not contain '..': {reference}")
    return candidate


def _validate_reference_suffix(
    candidate: Path, reference: str, allowed_suffixes: tuple[str, ...] | None
) -> None:
    if allowed_suffixes and candidate.suffix not in allowed_suffixes:
        raise ConfigError(f"configuration path has an unsupported suffix: {reference}")


def _resolve_contained_path(repo_root: str | Path, candidate: Path, reference: str) -> Path:
    root = Path(repo_root).resolve()
    resolved = (root / candidate).resolve(strict=False)
    if not resolved.is_relative_to(root):
        raise ConfigError(f"configuration path escapes the reviewed root: {reference}")
    return resolved


def resolve_repo_path(
    repo_root: str | Path,
    reference: str,
    *,
    existence: ReferenceExistence = ReferenceExistence.REQUIRED,
    allowed_suffixes: tuple[str, ...] | None = None,
) -> Path:
    """Resolve a trusted repository-relative path without escapes.

    Args:
        repo_root: Trusted repository or configuration root.
        reference: Repository-relative path to resolve.
        existence: Whether a resolved regular file must already exist.
        allowed_suffixes: Optional allowed resolved path suffixes.

    Returns:
        The resolved path contained under ``repo_root``.

    Raises:
        ConfigError: The reference is absolute, escapes the root, has an
            unsupported suffix or is missing when required.
    """
    text = _validate_reference_text(reference)
    candidate = _validate_relative_candidate(text)
    _validate_reference_suffix(candidate, text, allowed_suffixes)
    resolved = _resolve_contained_path(repo_root, candidate, text)
    if existence is ReferenceExistence.REQUIRED and not resolved.is_file():
        raise ConfigError(f"configuration path does not exist: {text}")
    return resolved


def file_sha256(path: str | Path) -> str:
    """Return the SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_sha256_str(text: str) -> str:
    """Return the SHA-256 digest of a text value."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ConfigFileHasher:
    """Digest helper implementing the project configuration hashing port."""

    def file_sha256(self, path: str | Path) -> str:
        """Return the SHA-256 digest of a trusted configuration file."""
        return file_sha256(path)

    def file_sha256_str(self, text: str) -> str:
        """Return the SHA-256 digest of a UTF-8 configuration text value."""
        return file_sha256_str(text)
