"""Read-only native capability discovery use case and evidence assembly.

Safety note: only the fixed allowlisted commands are probed with a 60-second
timeout via the read-only probe port; probe stdout, stderr and parsed JSON are
redacted before evidence assembly, and capability unavailability is recorded
without catching timeout runtime failures.
"""

from __future__ import annotations

import json
import logging
import shlex
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from sandboxspec.domain.errors import CapabilityError, ConfigError
from sandboxspec.domain.secrets import redact_text
from sandboxspec.services.ports import (
    CapabilityProbeGateway,
    Clock,
    CommandResultView,
    StateRepository,
)

logger = logging.getLogger(__name__)

COMMANDS: tuple[tuple[str, ...], ...] = (
    ("uname", "-m"),
    ("sw_vers",),
    ("sbx", "version"),
    ("sbx", "daemon", "status"),
    ("sbx", "settings", "ls", "--format", "json"),
    ("sbx", "env", "--help"),
    ("sbx", "env", "plan", "--help"),
    ("sbx", "env", "create", "--help"),
    ("sbx", "policy", "--help"),
    ("sbx", "policy", "ls", "--json"),
    ("sbx", "secret", "--help"),
    ("sbx", "port", "publish", "--help"),
    ("sbx", "ls", "--format", "json"),
    ("ssh", "-V"),
    ("code", "--version"),
    ("opencode", "--version"),
)

_REDACTED_JSON_KEYS = frozenset({"value", "secret", "placeholder", "password", "token"})
_STDOUT_LIMIT = 20000
_STDERR_LIMIT = 5000


def _display_argv(argv: Sequence[str]) -> str:
    return redact_text(shlex.join(list(argv)))


def _redact_mapping(value: Mapping[object, object]) -> dict[object, object]:
    redacted: dict[object, object] = {}
    for key, child in value.items():
        if isinstance(key, str) and key.lower() in _REDACTED_JSON_KEYS:
            redacted[key] = "<redacted>"
        else:
            redacted[key] = _redact_json(child)
    return redacted


def _redact_json(value: object) -> object:
    if isinstance(value, dict):
        return _redact_mapping(value)
    if isinstance(value, list):
        return [_redact_json(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def _parse_maybe_json(result: CommandResultView) -> object | None:
    text = result.stdout.strip()
    if not text or text[0] not in "[{":
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _format_utc_timestamp(moment: datetime) -> str:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ConfigError("clock must return a timezone-aware UTC datetime")
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_record(argv: Sequence[str], result: CommandResultView) -> dict[str, object]:
    record: dict[str, object] = {
        "argv": list(argv),
        "returncode": result.returncode,
        "stdout": redact_text(result.stdout)[:_STDOUT_LIMIT],
        "stderr": redact_text(result.stderr)[:_STDERR_LIMIT],
    }
    parsed = _parse_maybe_json(result)
    if parsed is not None:
        record["parsed"] = _redact_json(parsed)
    return record


class DiscoverCapabilitiesService:
    """Collect redacted read-only native capability evidence."""

    def __init__(
        self,
        ports: CapabilityProbeGateway,
        state: StateRepository | None = None,
        *,
        clock: Clock | None = None,
    ) -> None:
        """Bind the use case to a capability probe, optional state and clock."""
        self._ports = ports
        self._state = state
        self._clock = clock

    def _timestamp(self) -> str:
        if self._state is not None:
            return self._state.now()
        moment = self._clock() if self._clock is not None else datetime.now(UTC)
        return _format_utc_timestamp(moment)

    def _probe_command(self, argv: Sequence[str]) -> dict[str, object]:
        try:
            result = self._ports.run(argv)
        except CapabilityError as exc:
            logger.info(
                "capability probe unavailable: argv=%s error=%s",
                _display_argv(argv),
                redact_text(str(exc)),
            )
            return {"argv": list(argv), "status": "unavailable", "error": str(exc)}
        return _build_record(argv, result)

    def discover(self) -> dict[str, object]:
        """Collect read-only evidence records for every allowlisted command.

        Returns:
            Evidence with timestamp, read-only marker and ordered command records.

        Raises:
            ConfigError: The injected clock did not return an aware UTC datetime.
            RuntimeFailure: A probe timed out or otherwise failed at runtime.
        """
        records = [self._probe_command(argv) for argv in COMMANDS]
        return {"at": self._timestamp(), "read_only": True, "commands": records}


DiscoverCapabilities = DiscoverCapabilitiesService
