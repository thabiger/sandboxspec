from __future__ import annotations

import pytest

from sandboxspec import guardrails
from sandboxspec.errors import ConfigError, SecurityBlock


def test_mode_defaults_to_enforced_and_rejects_unknown() -> None:
    assert guardrails.validate_mode(None) == "enforced"
    assert guardrails.validate_mode("warn") == "warn"
    with pytest.raises(ConfigError, match="enforced, warn"):
        guardrails.validate_mode("strict")


def test_apply_findings_enforced_raises_and_warn_returns_warnings() -> None:
    finding = guardrails.GuardrailFinding("S02", "workspace", "host workspace mount", "layer.yaml")
    with pytest.raises(SecurityBlock, match="workspace"):
        guardrails.apply_findings([finding], "enforced")
    accepted = guardrails.apply_findings([finding], "warn")
    assert accepted == [finding]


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
