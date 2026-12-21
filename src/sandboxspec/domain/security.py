"""Pure security assertions for S01-S12 and local-only composition rules.

Safety note: checks do not trust configuration or guest output and never
redact away a finding. Native effective policy verification lives in the
security compatibility shim because it calls the policy gateway.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sandboxspec.domain.catalog import PlatformSpec, SecretCatalog
from sandboxspec.domain.errors import SecurityBlock
from sandboxspec.domain.network import ComposedRules, NativeRule, NetworkRule
from sandboxspec.domain.project import ProjectSpec, inference_endpoint_destination
from sandboxspec.domain.secrets import contains_secret_shape, redact_text
from sandboxspec.domain.settings import SettingMeta, check_assertions

_MANDATORY_SETTING_ASSERTIONS: dict[str, Any] = {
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


def check_mandatory_settings(metadata: Mapping[str, SettingMeta]) -> list[SecurityIssue]:
    """Check the mandatory effective host settings baseline."""
    issues: list[SecurityIssue] = []
    feature_ssh = metadata.get("feature.ssh")
    if feature_ssh is None:
        issues.append(
            SecurityIssue(
                "S03",
                "native setting feature.ssh is missing; the required SSH server control "
                "cannot be verified",
            )
        )
    elif not _feature_ssh_enabled(feature_ssh):
        issues.append(
            SecurityIssue(
                "S03",
                f"feature.ssh is not enabled: {feature_ssh.value!r} (source: {feature_ssh.source})",
            )
        )
    for key, expected in _MANDATORY_SETTING_ASSERTIONS.items():
        meta = metadata.get(key)
        if meta is None:
            issues.append(SecurityIssue("S03", f"mandatory native setting is missing: {key}"))
            continue
        if meta.value != expected or type(meta.value) is not type(expected):
            issues.append(
                SecurityIssue(
                    "S03",
                    f"{key} must be {expected!r}; observed {meta.value!r} (source: {meta.source})",
                )
            )
    return issues


def check_platform_assertions(
    platform: PlatformSpec,
    metadata: Mapping[str, SettingMeta],
) -> list[SecurityIssue]:
    """Check platform assertions and mandatory S01-S12 controls."""
    issues = check_mandatory_settings(metadata)
    assertions = platform.security.assertions.sbx.settings
    for violation in check_assertions(metadata, assertions):
        issues.append(
            SecurityIssue(
                "S03",
                f"assertion failed for {violation.key}: expected {violation.expected!r}, "
                f"observed {violation.actual!r} ({violation.reason}, source: {violation.source})",
            )
        )
    # The platform baseline stays mountless in both guardrail modes. A
    # host-mounted workspace is a project-scoped contract validated independently
    # against the resolved project root and native inspection.
    sandbox_assertions = platform.security.assertions.sandbox
    for key, mandatory in _MANDATORY_SANDBOX_ASSERTIONS.items():
        observed = sandbox_assertions.get(key, mandatory)
        if observed != mandatory:
            issues.append(
                SecurityIssue(
                    "S01" if key == "local_only" else "S03",
                    f"platform sandbox assertion {key} must be {mandatory!r}; got {observed!r}",
                )
            )
    return issues


def raise_for_issues(issues: Sequence[SecurityIssue]) -> None:
    """Raise SecurityBlock when assertion failures exist."""
    if not issues:
        return
    lines = [f"[{issue.code}] {issue.message}" for issue in issues]
    raise SecurityBlock(
        "security assertions failed:\n" + "\n".join(redact_text(line) for line in lines)
    )


def _split_destination(value: str) -> tuple[str, str | None]:
    normalized = value.lower().rstrip(".")
    if normalized.startswith("["):
        end = normalized.find("]")
        if end < 0:
            return normalized, None
        host = normalized[1:end]
        rest = normalized[end + 1 :]
        return host, rest[1:] if rest.startswith(":") else None
    if ":" in normalized:
        host, port = normalized.rsplit(":", 1)
        return host, port
    return normalized, None


def _host_covers(host: str, target_host: str) -> bool:
    if host == target_host:
        return True
    if host.startswith("*."):
        suffix = host[1:]  # ".example.com"
        return target_host.endswith(suffix) and target_host != suffix[1:]
    if host.startswith("**."):
        return target_host.endswith(host[2:])
    return False


def _deny_covers(denies: Sequence[NetworkRule], target: str) -> bool:
    target_host, target_port = _split_destination(target)
    for rule in denies:
        host, port = _split_destination(rule.destination)
        if target_port is not None and port is not None and target_port != port:
            continue
        if _host_covers(host, target_host):
            return True
    return False


def _missing_hosted_denies(composed: ComposedRules) -> list[SecurityIssue]:
    return [
        SecurityIssue(
            "S11",
            f"local-only project does not deny hosted inference target {target}",
        )
        for target in HOSTED_INFERENCE_TARGETS
        if not _deny_covers(composed.denies, target)
    ]


def _local_endpoint_issues(project: ProjectSpec) -> list[SecurityIssue]:
    local = project.inference.local
    if local is None:
        return []
    destination = inference_endpoint_destination(local.endpoint, "project.inference.local.endpoint")
    destination_host, _ = _split_destination(destination)
    for target in HOSTED_INFERENCE_TARGETS:
        target_host, _ = _split_destination(target)
        if destination_host == target_host:
            return [
                SecurityIssue(
                    "S11",
                    "local-only project local endpoint targets hosted inference host "
                    f"{destination_host}",
                )
            ]
    return []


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
        entry = secrets_catalog.get(name)
        if entry is None:
            issues.append(SecurityIssue("S11", f"unknown secret catalog entry: {name}"))
        elif entry.service != "local-inference":
            issues.append(
                SecurityIssue(
                    "S11",
                    f"local-only project references non-local secret service: {name}",
                )
            )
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


def required_settings_document() -> dict[str, Any]:
    """Return the mandatory secure settings document."""
    return {
        "feature.ssh": {"enabled": True},
        **_MANDATORY_SETTING_ASSERTIONS,
    }
