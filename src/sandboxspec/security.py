"""Independent security assertions for S01-S12.

These checks do not trust the configuration or guest output. They inspect
native effective settings, native policy decisions, sandbox inspection data and
the trusted composition.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sandboxspec import config, policy
from sandboxspec.errors import SecurityBlock
from sandboxspec.policy import ComposedRules, NativeRule, NetworkRule
from sandboxspec.runner import Runner, redact_text
from sandboxspec.settings import SettingMeta, check_assertions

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

_SECRET_SHAPES = (
    re.compile(r"sbx-cs-[A-Za-z0-9_-]{8,}"),
    re.compile(r"oc_sk_[A-Za-z0-9._-]{8,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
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
    platform: Mapping[str, Any],
    metadata: Mapping[str, SettingMeta],
) -> list[SecurityIssue]:
    """Check platform assertions and mandatory S01-S12 controls."""
    issues = check_mandatory_settings(metadata)
    assertions = platform["security"]["assertions"]["sbx"]["settings"]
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
    sandbox_assertions = platform["security"]["assertions"]["sandbox"]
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


def _deny_covers(denies: Sequence[NetworkRule], target: str) -> bool:
    target_host, target_port = _split_destination(target)
    for rule in denies:
        host, port = _split_destination(rule.destination)
        if target_port is not None and port is not None and target_port != port:
            continue
        if host == target_host:
            return True
        if host.startswith("*."):
            suffix = host[1:]  # ".example.com"
            if target_host.endswith(suffix) and target_host != suffix[1:]:
                return True
        if host.startswith("**."):
            suffix = host[2:]  # ".example.com"
            if target_host.endswith(suffix):
                return True
    return False


def check_local_only(
    project: Mapping[str, Any],
    composed: ComposedRules,
    *,
    secrets_catalog: Mapping[str, Any] | None = None,
) -> list[SecurityIssue]:
    """Check local-only inference consent, denies and secret scope."""
    issues: list[SecurityIssue] = []
    inference = project["inference"]
    if inference["mode"] == "local-only" and inference["allow_hosted_data_transfer"]:
        issues.append(SecurityIssue("S11", "local-only project allows hosted data transfer"))
    if inference["mode"] == "local-only":
        for target in HOSTED_INFERENCE_TARGETS:
            if not _deny_covers(composed.denies, target):
                issues.append(
                    SecurityIssue(
                        "S11",
                        f"local-only project does not deny hosted inference target {target}",
                    )
                )
        local = inference.get("local")
        if isinstance(local, dict) and isinstance(local.get("endpoint"), str):
            destination = config.inference_endpoint_destination(
                local["endpoint"],
                "project.inference.local.endpoint",
            )
            destination_host, _ = _split_destination(destination)
            for target in HOSTED_INFERENCE_TARGETS:
                target_host, _ = _split_destination(target)
                if destination_host == target_host:
                    issues.append(
                        SecurityIssue(
                            "S11",
                            "local-only project local endpoint targets hosted inference host "
                            f"{destination_host}",
                        )
                    )
                    break
        if project["secrets"]["references"]:
            if secrets_catalog is None:
                issues.append(
                    SecurityIssue(
                        "S11", "local-only project references secrets without a resolved catalog"
                    )
                )
            else:
                for name in project["secrets"]["references"]:
                    entry = secrets_catalog.get(name)
                    if entry is None:
                        issues.append(SecurityIssue("S11", f"unknown secret catalog entry: {name}"))
                    elif entry.get("service") != "local-inference":
                        issues.append(
                            SecurityIssue(
                                "S11",
                                f"local-only project references non-local secret service: {name}",
                            )
                        )
    return issues


def check_composition_security(
    project: Mapping[str, Any],
    composed: ComposedRules,
    *,
    secrets_catalog: Mapping[str, Any] | None = None,
) -> list[SecurityIssue]:
    """Check project composition security assertions."""
    return check_local_only(project, composed, secrets_catalog=secrets_catalog)


def check_policy_effective(
    runner: Runner,
    sandbox: str,
    composed: ComposedRules,
) -> list[SecurityIssue]:
    """Check effective native policy decisions for desired rules."""
    issues: list[SecurityIssue] = []
    for violation in policy.verify_policy(runner, sandbox, composed):
        issues.append(
            SecurityIssue(
                "S04",
                f"policy verification failed for {violation.rule.destination}: {violation.reason}",
            )
        )
    return issues


def assert_no_secret_text(text: str, *, where: str) -> None:
    """Reject credential-shaped text in output artifacts."""
    for pattern in _SECRET_SHAPES:
        if pattern.search(text):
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
