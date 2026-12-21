"""Compatibility shim re-exporting guardrail rules from the domain layer."""

from __future__ import annotations

from sandboxspec.domain.errors import ConfigError, SecurityBlock
from sandboxspec.domain.guardrails import (
    DEFAULT_MODE,
    MODES,
    GuardrailFinding,
    SecurityMode,
    apply_findings,
    validate_mode,
)

__all__ = [
    "DEFAULT_MODE",
    "MODES",
    "ConfigError",
    "GuardrailFinding",
    "SecurityBlock",
    "SecurityMode",
    "apply_findings",
    "validate_mode",
]
