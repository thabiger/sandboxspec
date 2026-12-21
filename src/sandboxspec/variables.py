"""Compatibility shim re-exporting project variable resolution from the domain layer."""

from __future__ import annotations

from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.variables import (
    LOCAL_DESTINATION_VAR,
    LOCAL_ENDPOINT_VAR,
    RESERVED_VARIABLES,
    VARIABLE_NAME_RE,
    ResolvedValue,
    resolve_string,
    resolve_with_info,
    validate_template,
)

__all__ = [
    "LOCAL_DESTINATION_VAR",
    "LOCAL_ENDPOINT_VAR",
    "RESERVED_VARIABLES",
    "VARIABLE_NAME_RE",
    "ConfigError",
    "ResolvedValue",
    "resolve_string",
    "resolve_with_info",
    "validate_template",
]
