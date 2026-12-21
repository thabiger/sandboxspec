"""Strict project variable interpolation for reviewed configuration values.

Variable values come only from project native environment layers; secrets must
never be stored there.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from sandboxspec.domain.errors import ConfigError

VARIABLE_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_PLACEHOLDER_RE = re.compile(r"\$\{([A-Z][A-Z0-9_]*)\}")
LOCAL_ENDPOINT_VAR = "SANDBOXSPEC_LOCAL_ENDPOINT"
LOCAL_DESTINATION_VAR = "SANDBOXSPEC_LOCAL_DESTINATION"
RESERVED_VARIABLES = frozenset({LOCAL_ENDPOINT_VAR, LOCAL_DESTINATION_VAR})


@dataclass(frozen=True)
class ResolvedValue:
    """A configuration string with its template, resolved value and variable names."""

    template: str
    resolved: str
    names: tuple[str, ...]

    def display(self) -> str:
        """Render the template and resolved value for plan provenance."""
        if self.template == self.resolved:
            return self.resolved
        if not self.names:
            return self.resolved
        used = ", ".join(self.names)
        return f"{self.resolved} (template: {self.template}; variables: {used})"


def validate_template(value: str, where: str) -> tuple[str, ...]:
    """Validate ``${NAME}`` placeholders and return referenced variable names."""
    if not isinstance(value, str):
        raise ConfigError(f"{where} must be a string")
    names: list[str] = []
    index = 0
    while True:
        start = value.find("${", index)
        if start < 0:
            break
        end = value.find("}", start + 2)
        if end < 0:
            raise ConfigError(f"{where} has an unterminated variable placeholder")
        name = value[start + 2 : end]
        if not VARIABLE_NAME_RE.fullmatch(name):
            raise ConfigError(f"{where} has an invalid variable placeholder: ${{{name}}}")
        if name not in names:
            names.append(name)
        index = end + 1
    return tuple(names)


def resolve_string(value: str, variables: Mapping[str, str], where: str) -> str:
    """Resolve strict ``${NAME}`` placeholders from project variables."""
    return resolve_with_info(value, variables, where).resolved


def resolve_with_info(value: str, variables: Mapping[str, str], where: str) -> ResolvedValue:
    """Resolve a string and return template/resolved provenance."""
    names = validate_template(value, where)

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in variables:
            raise ConfigError(f"{where} references undefined variable: {name}")
        resolved_value = variables[name]
        if resolved_value == "":
            raise ConfigError(f"{where} references empty variable: {name}")
        return resolved_value

    resolved = _PLACEHOLDER_RE.sub(replace, value)
    if "${" in resolved:
        raise ConfigError(f"{where} contains nested variable placeholder after resolution")
    return ResolvedValue(template=value, resolved=resolved, names=names)
