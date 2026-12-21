"""Guardrail modes and mode-sensitive findings for native environment features.

``enforced`` is the safe default and blocks host-exposing vendor features.
``warn`` is an explicit project-contract opt-in that reports the same findings
as warnings while retaining always-hard repository safeguards.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from sandboxspec.domain.errors import ConfigError, SecurityBlock
from sandboxspec.domain.secrets import redact_text


class SecurityMode(StrEnum):
    """Guardrail mode for mode-sensitive native feature findings."""

    ENFORCED = "enforced"
    WARN = "warn"


DEFAULT_MODE = SecurityMode.ENFORCED.value
MODES = frozenset(mode.value for mode in SecurityMode)


@dataclass(frozen=True)
class GuardrailFinding:
    """One mode-sensitive finding about a native environment feature."""

    code: str
    field: str
    message: str
    source: str = ""

    def display(self) -> str:
        """Render a redacted human-readable finding line."""
        where = f" ({self.source})" if self.source else ""
        return redact_text(f"[{self.code}] {self.field}: {self.message}{where}")


def _validate_security_mode(value: object, where: str) -> SecurityMode:
    if value is None:
        return SecurityMode.ENFORCED
    if isinstance(value, SecurityMode):
        return value
    if not isinstance(value, str) or value not in MODES:
        raise ConfigError(f"{where} must be one of: enforced, warn")
    return SecurityMode(value)


def validate_mode(value: object, where: str = "security.mode") -> str:
    """Validate and return a project guardrail mode string."""
    return _validate_security_mode(value, where).value


def apply_findings(findings: Sequence[GuardrailFinding], mode: str) -> list[GuardrailFinding]:
    """Enforce findings in enforced mode and return them as warnings in warn mode.

    Args:
        findings: Mode-sensitive findings collected from validation or inspection.
        mode: Validated project guardrail mode (``enforced`` or ``warn``).

    Returns:
        Findings accepted as warnings (empty in enforced mode).

    Raises:
        ConfigError: The mode is invalid.
        SecurityBlock: ``enforced`` mode observed one or more findings.
    """
    validated_mode = _validate_security_mode(mode, "security.mode")
    if validated_mode is SecurityMode.WARN:
        return list(findings)
    if findings:
        lines = [finding.display() for finding in findings]
        raise SecurityBlock("guardrail findings in enforced mode:\n" + "\n".join(lines))
    return []
