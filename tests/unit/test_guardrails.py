from __future__ import annotations

import pytest

from sandboxspec.domain import guardrails
from sandboxspec.domain import guardrails as domain_guardrails
from sandboxspec.domain.errors import ConfigError, SecurityBlock
from sandboxspec.domain.guardrails import SecurityMode


def test_mode_defaults_to_enforced_and_rejects_unknown() -> None:
    assert guardrails.validate_mode(None) == "enforced"
    assert guardrails.validate_mode("warn") == "warn"
    with pytest.raises(ConfigError, match="enforced, warn"):
        guardrails.validate_mode("strict")


def test_validation_error_message_and_where_are_unchanged() -> None:
    with pytest.raises(ConfigError) as excinfo:
        domain_guardrails.validate_mode("strict", "project.security.mode")
    assert str(excinfo.value) == "project.security.mode must be one of: enforced, warn"


def test_security_mode_enum_is_string_compatible() -> None:
    assert guardrails.GuardrailFinding is domain_guardrails.GuardrailFinding
    assert guardrails.validate_mode is domain_guardrails.validate_mode
    assert guardrails.apply_findings is domain_guardrails.apply_findings
    assert guardrails.DEFAULT_MODE == "enforced"
    assert type(guardrails.DEFAULT_MODE) is str
    assert sorted(guardrails.MODES) == ["enforced", "warn"]
    assert SecurityMode.ENFORCED == "enforced"
    assert SecurityMode.WARN == "warn"
    assert isinstance(SecurityMode.WARN, str)
    assert str(SecurityMode.WARN) == "warn"
    assert f"{SecurityMode.WARN}" == "warn"
    assert domain_guardrails.validate_mode(None) == "enforced"
    assert domain_guardrails.validate_mode("warn") == "warn"
    assert domain_guardrails.validate_mode(SecurityMode.WARN) == "warn"
    assert type(domain_guardrails.validate_mode(None)) is str
    assert type(domain_guardrails.validate_mode("warn")) is str


def test_apply_findings_enforced_raises_and_warn_returns_warnings() -> None:
    finding = guardrails.GuardrailFinding("S02", "workspace", "host workspace mount", "layer.yaml")
    with pytest.raises(SecurityBlock, match="workspace"):
        guardrails.apply_findings([finding], "enforced")
    accepted = guardrails.apply_findings([finding], "warn")
    assert accepted == [finding]
    assert guardrails.apply_findings([], "enforced") == []
    assert guardrails.apply_findings([], "warn") == []


def test_apply_findings_enforced_message_and_display_are_unchanged() -> None:
    finding = domain_guardrails.GuardrailFinding(
        "S06",
        "env.API_KEY",
        "value sk-abcdefghijklmnop was found",
        "layer.yaml",
    )
    assert finding.display() == "[S06] env.API_KEY: value <redacted> was found (layer.yaml)"
    plain = domain_guardrails.GuardrailFinding("S02", "workspace", "host workspace mount")
    assert plain.display() == "[S02] workspace: host workspace mount"
    with pytest.raises(SecurityBlock) as excinfo:
        domain_guardrails.apply_findings([finding], "enforced")
    assert str(excinfo.value) == (
        "guardrail findings in enforced mode:\n"
        "[S06] env.API_KEY: value <redacted> was found (layer.yaml)"
    )


def test_finding_display_redacts_credentials() -> None:
    finding = guardrails.GuardrailFinding(
        "S06",
        "env.API_KEY",
        "value sk-abcdefghijklmnopqrstuvwxyz was found",
        "layer.yaml",
    )
    rendered = finding.display()
    assert "[S06]" in rendered
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in rendered
    assert "<redacted>" in rendered
