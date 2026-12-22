"""Pure security assertions for S01-S12 and local-only composition rules.

Safety note: checks do not trust configuration or guest output and never
redact away a finding. Native effective policy verification lives in the
security compatibility shim because it calls the policy gateway.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from sandboxspec.domain.catalog import PlatformSpec, SecretCatalog
from sandboxspec.domain.errors import SecurityBlock
from sandboxspec.domain.network import (
    ComposedRules,
    NativeRule,
    NetworkRule,
    destination_covers,
    split_destination,
)
from sandboxspec.domain.operations import WhitespaceHandling
from sandboxspec.domain.project import ProjectSpec, inference_endpoint_destination
from sandboxspec.domain.secrets import contains_secret_shape, redact_text
from sandboxspec.domain.settings import SettingMeta, check_assertions

_MANDATORY_SETTING_ASSERTIONS: dict[str, object] = {
    "ssh.agentForwardingEnabled": False,
    "ssh.autoCreate": False,
    "browser.enabled": False,
    "clipboard.imagePaste": False,
    "skills.defaultMode": "off",
    "sandbox.fuse": False,
    "mounts.allowSensitiveState": False,
    "env.rememberHostCommands": False,
}

_MANDATORY_SANDBOX_ASSERTIONS = {
    "local_only": True,
    "mountless": True,
    "loopback_ports_only": True,
    "host_mcp": False,
    "shared_skills": False,
}

HOSTED_INFERENCE_TARGETS = (
    "opencode.ai:443",
    "api.openai.com:443",
    "api.anthropic.com:443",
    "openrouter.ai:443",
    "api.groq.com:443",
    "api.x.ai:443",
    "generativelanguage.googleapis.com:443",
    "aiplatform.googleapis.com:443",
    "vertexai.googleapis.com:443",
)


@dataclass(frozen=True)
class SecurityIssue:
    """One independent security assertion failure."""

    code: str
    message: str


def _feature_ssh_enabled(meta: SettingMeta) -> bool:
    value = meta.value
    return isinstance(value, dict) and value.get("enabled") is True


def _feature_ssh_issues(metadata: Mapping[str, SettingMeta]) -> list[SecurityIssue]:
    feature_ssh = metadata.get("feature.ssh")
    if feature_ssh is None:
        return [
            SecurityIssue(
                "S03",
                "native setting feature.ssh is missing; the required SSH server control "
                "cannot be verified",
            )
        ]
    if _feature_ssh_enabled(feature_ssh):
        return []
    return [
        SecurityIssue(
            "S03",
            f"feature.ssh is not enabled: {feature_ssh.value!r} (source: {feature_ssh.source})",
        )
    ]


def _mandatory_setting_issues(metadata: Mapping[str, SettingMeta]) -> list[SecurityIssue]:
    issues: list[SecurityIssue] = []
    for key, expected in _MANDATORY_SETTING_ASSERTIONS.items():
        meta = metadata.get(key)
        if meta is None:
            issues.append(SecurityIssue("S03", f"mandatory native setting is missing: {key}"))
            continue
        if meta.value == expected and type(meta.value) is type(expected):
            continue
        issues.append(
            SecurityIssue(
                "S03",
                f"{key} must be {expected!r}; observed {meta.value!r} (source: {meta.source})",
            )
        )
    return issues


def check_mandatory_settings(metadata: Mapping[str, SettingMeta]) -> list[SecurityIssue]:
    """Check the mandatory effective host settings baseline."""
    return [*_feature_ssh_issues(metadata), *_mandatory_setting_issues(metadata)]


def _platform_setting_assertion_issues(
    platform: PlatformSpec,
    metadata: Mapping[str, SettingMeta],
) -> list[SecurityIssue]:
    assertions = platform.security.assertions.sbx.settings
    return [
        SecurityIssue(
            "S03",
            f"assertion failed for {violation.key}: expected {violation.expected!r}, "
            f"observed {violation.actual!r} ({violation.reason}, source: {violation.source})",
        )
        for violation in check_assertions(metadata, assertions)
    ]


def _sandbox_assertion_issues(platform: PlatformSpec) -> list[SecurityIssue]:
    # The platform baseline stays mountless in both guardrail modes. A
    # host-mounted workspace is a project-scoped contract validated independently
    # against the resolved project root and native inspection.
    sandbox_assertions = platform.security.assertions.sandbox
    issues: list[SecurityIssue] = []
    for key, mandatory in _MANDATORY_SANDBOX_ASSERTIONS.items():
        observed = sandbox_assertions.get(key, mandatory)
        if observed == mandatory:
            continue
        issues.append(
            SecurityIssue(
                "S01" if key == "local_only" else "S03",
                f"platform sandbox assertion {key} must be {mandatory!r}; got {observed!r}",
            )
        )
    return issues


def check_platform_assertions(
    platform: PlatformSpec,
    metadata: Mapping[str, SettingMeta],
) -> list[SecurityIssue]:
    """Check platform assertions and mandatory S01-S12 controls."""
    return [
        *check_mandatory_settings(metadata),
        *_platform_setting_assertion_issues(platform, metadata),
        *_sandbox_assertion_issues(platform),
    ]


def raise_for_issues(issues: Sequence[SecurityIssue]) -> None:
    """Raise SecurityBlock when assertion failures exist."""
    if not issues:
        return
    lines = [f"[{issue.code}] {issue.message}" for issue in issues]
    raise SecurityBlock(
        "security assertions failed:\n" + "\n".join(redact_text(line) for line in lines)
    )


def _deny_covers(denies: Sequence[NetworkRule], target: str) -> bool:
    """Return whether any deny rule covers a target destination."""
    return any(
        destination_covers(rule.destination, target, whitespace=WhitespaceHandling.PRESERVE)
        for rule in denies
    )


def _missing_hosted_denies(composed: ComposedRules) -> list[SecurityIssue]:
    return [
        SecurityIssue(
            "S11",
            f"local-only project does not deny hosted inference target {target}",
        )
        for target in HOSTED_INFERENCE_TARGETS
        if not _deny_covers(composed.denies, target)
    ]


def _destination_host(destination: str) -> str:
    return split_destination(destination, whitespace=WhitespaceHandling.PRESERVE)[0]


def _local_endpoint_issues(project: ProjectSpec) -> list[SecurityIssue]:
    local = project.inference.local
    if local is None:
        return []
    destination = inference_endpoint_destination(local.endpoint, "project.inference.local.endpoint")
    destination_host = _destination_host(destination)
    if not any(
        destination_host == _destination_host(target) for target in HOSTED_INFERENCE_TARGETS
    ):
        return []
    return [
        SecurityIssue(
            "S11",
            f"local-only project local endpoint targets hosted inference host {destination_host}",
        )
    ]


def _secret_reference_issues(name: str, secrets_catalog: SecretCatalog) -> list[SecurityIssue]:
    entry = secrets_catalog.get(name)
    if entry is None:
        return [SecurityIssue("S11", f"unknown secret catalog entry: {name}")]
    if entry.service == "local-inference":
        return []
    return [
        SecurityIssue(
            "S11",
            f"local-only project references non-local secret service: {name}",
        )
    ]


def _secret_scope_issues(
    project: ProjectSpec,
    secrets_catalog: SecretCatalog | None,
) -> list[SecurityIssue]:
    if not project.secrets.references:
        return []
    if secrets_catalog is None:
        return [
            SecurityIssue("S11", "local-only project references secrets without a resolved catalog")
        ]
    issues: list[SecurityIssue] = []
    for name in project.secrets.references:
        issues.extend(_secret_reference_issues(name, secrets_catalog))
    return issues


def check_local_only(
    project: ProjectSpec,
    composed: ComposedRules,
    *,
    secrets_catalog: SecretCatalog | None = None,
) -> list[SecurityIssue]:
    """Check local-only inference consent, denies and secret scope."""
    issues: list[SecurityIssue] = []
    inference = project.inference
    if inference.mode != "local-only":
        return issues
    if inference.allow_hosted_data_transfer:
        issues.append(SecurityIssue("S11", "local-only project allows hosted data transfer"))
    issues.extend(_missing_hosted_denies(composed))
    issues.extend(_local_endpoint_issues(project))
    issues.extend(_secret_scope_issues(project, secrets_catalog))
    return issues


def check_composition_security(
    project: ProjectSpec,
    composed: ComposedRules,
    *,
    secrets_catalog: SecretCatalog | None = None,
) -> list[SecurityIssue]:
    """Check project composition security assertions."""
    return check_local_only(project, composed, secrets_catalog=secrets_catalog)


def assert_no_secret_text(text: str, *, where: str) -> None:
    """Reject credential-shaped text in output artifacts."""
    if contains_secret_shape(text):
        raise SecurityBlock(f"credential-shaped value detected in {where}")


def assert_native_rules_have_no_raw_secrets(rules: Sequence[NativeRule]) -> None:
    """Reject credential-shaped native rule resources."""
    for rule in rules:
        assert_no_secret_text(" ".join(rule.resources), where=f"native rule {rule.id}")


def required_settings_document() -> dict[str, object]:
    """Return the mandatory secure settings document."""
    return {
        "feature.ssh": {"enabled": True},
        **_MANDATORY_SETTING_ASSERTIONS,
    }
