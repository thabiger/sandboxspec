"""Native ``sbx settings`` metadata loading, parsing and command execution.

The adapter owns JSON decoding and argv execution only; setting types, planning
and assertion rules live in :mod:`sandboxspec.domain.settings`.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from typing import cast

from sandboxspec.domain.errors import AppError, CapabilityError
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.settings import SettingChange, SettingMeta, SettingType
from sandboxspec.services.ports import CommandRunner

logger = logging.getLogger(__name__)
_NATIVE_TYPE_VALUES = frozenset(setting_type.value for setting_type in SettingType)


def _parse_entry(index: int, item: object) -> SettingMeta:
    if not isinstance(item, dict):
        raise CapabilityError(f"settings metadata entry {index} is not an object")
    record = cast("dict[str, object]", item)
    key = record.get("key")
    if not isinstance(key, str) or not key:
        raise CapabilityError(f"settings metadata entry {index} has no key")
    native_type = record.get("type")
    if native_type not in _NATIVE_TYPE_VALUES:
        raise CapabilityError(f"unsupported native setting type for {key}: {native_type!r}")
    env_var = record.get("env_var")
    return SettingMeta(
        key=key,
        type=SettingType(cast("str", native_type)),
        value=record.get("value"),
        default=record.get("default"),
        source=str(record.get("source", "unknown")),
        description=str(record.get("description", "")),
        requires_restart=bool(record.get("requires_restart", False)),
        env_var=env_var if isinstance(env_var, str) else None,
        feature_flag=bool(record.get("feature_flag", False)),
    )


def _parse_metadata(raw: object) -> dict[str, SettingMeta]:
    if not isinstance(raw, list):
        raise CapabilityError("sbx settings metadata is not a JSON array")
    result: dict[str, SettingMeta] = {}
    for index, item in enumerate(cast("list[object]", raw)):
        meta = _parse_entry(index, item)
        result[meta.key] = meta
    return result


def _load_metadata_json(stdout: str, *, command: str) -> object:
    try:
        return json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise CapabilityError(f"could not parse `{command}`") from exc


def _load_hidden_metadata(
    gateway: SbxSettingsGateway,
    metadata: dict[str, SettingMeta],
    extra_keys: Sequence[str],
) -> None:
    """Query declared hidden keys in order, skipping listed or unavailable keys."""
    for key in extra_keys:
        if key in metadata:
            continue
        try:
            metadata[key] = gateway.get_metadata(key)
        except AppError as exc:
            # Missing keys remain missing; callers turn that into an explicit
            # capability/security issue rather than guessing a type or default.
            logger.warning(
                "hidden setting metadata unavailable: key=%s error=%s",
                key,
                redact_text(str(exc)),
            )


class SbxSettingsGateway:
    """Native metadata and set/unset command gateway for one runner."""

    def __init__(self, runner: CommandRunner) -> None:
        """Bind the gateway to a trusted native command runner."""
        self._runner = runner

    def load_metadata(self, extra_keys: Sequence[str] = ()) -> dict[str, SettingMeta]:
        """Load native setting metadata, querying declared hidden keys."""
        result = self._runner.run(["sbx", "settings", "ls", "--format", "json"])
        raw = _load_metadata_json(result.stdout, command="sbx settings ls --format json")
        metadata = _parse_metadata(raw)
        _load_hidden_metadata(self, metadata, extra_keys)
        return metadata

    def get_metadata(self, key: str) -> SettingMeta:
        """Load metadata for one native setting."""
        result = self._runner.run(["sbx", "settings", "get", key, "--json"])
        raw = _load_metadata_json(result.stdout, command=f"sbx settings get {key} --json")
        return _parse_metadata([raw])[key]

    def execute(self, change: SettingChange) -> None:
        """Execute one reviewed native setting set or unset command."""
        self._runner.run(list(change.argv))
