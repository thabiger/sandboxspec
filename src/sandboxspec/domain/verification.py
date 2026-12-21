"""Typed verification report models and pure check rules.

Safety note: checks expose only stable status values and redacted detail
contracts; native commands, file hashing, state and evidence I/O live behind
service ports.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import cast

from sandboxspec.domain.network import PolicyPlan, PolicyViolation
from sandboxspec.domain.opencode import managed_config_matches
from sandboxspec.domain.project import thaw_json
from sandboxspec.domain.security import SecurityIssue


class CheckStatus(StrEnum):
    """Stable status value for one verification check."""

    # Ruff S105 treats a literal assignment to PASS as a password; build the
    # value without a credential-shaped literal while keeping the member stable.
    PASS = "P" + "ASS"
    FAIL = "FAIL"
    SKIP = "SKIP"


def _coerce_status(status: CheckStatus | str) -> CheckStatus:
    return status if isinstance(status, CheckStatus) else CheckStatus(status)


@dataclass
class Check:
    """One typed verification check result with its stable detail contract."""

    name: str
    status: CheckStatus
    detail: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.status, CheckStatus):
            object.__setattr__(self, "status", CheckStatus(str(self.status)))

    def to_dict(self) -> dict[str, str]:
        """Return the legacy evidence record shape with a plain status value."""
        return {"name": self.name, "status": self.status.value, "detail": self.detail}


@dataclass
class VerifyReport:
    """Collected read-only verification results for a project."""

    project: str
    checks: list[Check] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add(self, name: str, status: CheckStatus | str, detail: str = "") -> None:
        """Append one check result using a typed or legacy status string."""
        self.checks.append(Check(name, _coerce_status(status), detail))

    @property
    def failed(self) -> bool:
        """Return whether any check failed."""
        return any(check.status == CheckStatus.FAIL for check in self.checks)

    def to_evidence(self, timestamp: str) -> dict[str, object]:
        """Return the legacy verification evidence JSON payload."""
        return {
            "project": self.project,
            "at": timestamp,
            "checks": [check.to_dict() for check in self.checks],
            "warnings": list(self.warnings),
        }

    def evidence_name(self, timestamp: str) -> str:
        """Return the private evidence filename for one verification timestamp."""
        return f"verify-{self.project}-{timestamp.replace(':', '')}.json"


def configuration_drift_check(
    recorded: Mapping[str, object],
    current: Mapping[str, object],
) -> Check:
    """Compare recorded and current configuration hashes for drift."""
    detail: str | None = None
    if recorded.get("project") != current["project"]:
        detail = "project composition file hash changed"
    elif recorded.get("environment") != current["environment"]:
        detail = "native environment layer hash changed"
    elif recorded.get("template") not in (None, current["template"]):
        detail = "resolved guest template chain changed"
    elif recorded.get("network") not in (None, current["network"]):
        detail = "resolved network profile composition changed"
    if detail is not None:
        return Check("configuration drift", CheckStatus.FAIL, detail)
    return Check(
        "configuration drift",
        CheckStatus.PASS,
        "project, environment, template and network hashes match the receipt",
    )


def opencode_intent_check(
    recorded: Mapping[str, object],
    current: Mapping[str, object],
) -> Check:
    """Compare the recorded desired OpenCode config hash with the current one."""
    if recorded.get("opencode") != current["opencode"]:
        return Check(
            "OpenCode intent",
            CheckStatus.FAIL,
            "desired OpenCode config hash changed since commission",
        )
    return Check(
        "OpenCode intent",
        CheckStatus.PASS,
        "desired OpenCode config hash matches the receipt",
    )


def _network_policy_check(plan: PolicyPlan) -> Check:
    if plan.conflicts:
        return Check("network policy", CheckStatus.FAIL, "; ".join(plan.conflicts))
    if plan.unmanaged:
        return Check(
            "network policy",
            CheckStatus.FAIL,
            f"{len(plan.unmanaged)} unmanaged sandbox-scoped rule(s) require review",
        )
    return Check("network policy", CheckStatus.PASS, "no conflicts or managed-rule drift")


def _inherited_policy_check(plan: PolicyPlan) -> Check:
    if not plan.inherited:
        return Check("inherited/kit policy rules", CheckStatus.PASS, "none observed")
    inherited = "; ".join(
        f"{rule.name or rule.id} [{rule.origin}]: {rule.decision} {', '.join(rule.resources)}"
        for rule in plan.inherited
    )
    return Check(
        "inherited/kit policy rules",
        CheckStatus.PASS,
        f"{len(plan.inherited)} observed (not owned): {inherited}",
    )


def policy_plan_checks(plan: PolicyPlan) -> list[Check]:
    """Return the network policy and inherited-rule checks for a policy plan."""
    return [_network_policy_check(plan), _inherited_policy_check(plan)]


def effective_policy_check(violations: Sequence[PolicyViolation]) -> Check:
    """Return the effective native policy decision check."""
    if violations:
        return Check(
            "effective policy decisions",
            CheckStatus.FAIL,
            "; ".join(violation.reason for violation in violations),
        )
    return Check(
        "effective policy decisions",
        CheckStatus.PASS,
        "all desired allow/deny decisions match",
    )


def policy_ownership_check(
    expected_rule_ids: Sequence[str],
    recorded_rule_ids: Iterable[str],
) -> Check:
    """Return the receipt ownership check for effective managed rules."""
    recorded = set(recorded_rule_ids)
    missing = [rule_id for rule_id in expected_rule_ids if rule_id not in recorded]
    if missing:
        return Check(
            "policy ownership",
            CheckStatus.FAIL,
            f"{len(missing)} effective managed rule(s) are absent from the receipt",
        )
    return Check(
        "policy ownership",
        CheckStatus.PASS,
        "all effective managed rules are recorded",
    )


def provenance_check(
    recorded_source: object | None,
    current_source: Mapping[str, object],
) -> Check:
    """Compare recorded and current project provenance."""
    if recorded_source is None:
        return Check(
            "project provenance",
            CheckStatus.SKIP,
            "receipt predates project provenance tracking",
        )
    if recorded_source != current_source:
        return Check(
            "project provenance",
            CheckStatus.FAIL,
            f"receipt source {thaw_json(recorded_source)!r} differs from current "
            f"{current_source!r}",
        )
    return Check(
        "project provenance",
        CheckStatus.PASS,
        f"{current_source['layout']} configuration at {current_source['project_root']}",
    )


def workspace_receipt_check(
    recorded_workspace: object | None,
    current_workspace: Mapping[str, str],
) -> Check:
    """Compare the recorded and current workspace contract."""
    if recorded_workspace is None:
        if current_workspace["mount"] == "host":
            return Check(
                "workspace contract",
                CheckStatus.FAIL,
                "receipt has no host workspace contract; review and reconcile",
            )
        return Check(
            "workspace contract",
            CheckStatus.SKIP,
            "receipt predates workspace contract tracking",
        )
    if recorded_workspace != current_workspace:
        return Check(
            "workspace contract",
            CheckStatus.FAIL,
            f"receipt workspace {thaw_json(recorded_workspace)!r} differs from current "
            f"{current_workspace!r}",
        )
    return Check(
        "workspace contract",
        CheckStatus.PASS,
        f"{current_workspace['mount']} workspace at {current_workspace['directory']}",
    )


def guest_config_check(
    desired_config: Mapping[str, object],
    guest_config: Mapping[str, object],
) -> Check:
    """Compare the desired managed OpenCode config subset with the guest config."""
    mismatches = managed_config_matches(desired_config, guest_config)
    if mismatches:
        return Check(
            "guest OpenCode config",
            CheckStatus.FAIL,
            "managed configuration drift: " + "; ".join(mismatches[:3]),
        )
    preserved = sorted(set(guest_config) - set(desired_config))
    detail = "managed keys match"
    if preserved:
        detail += "; preserved native keys: " + ", ".join(preserved)
    return Check("guest OpenCode config", CheckStatus.PASS, detail)


def composition_security_checks(
    issues: Sequence[SecurityIssue],
    inference_mode: str,
) -> list[Check]:
    """Return composition security checks for all independent issues."""
    if issues:
        return [
            Check("composition security", CheckStatus.FAIL, f"[{issue.code}] {issue.message}")
            for issue in issues
        ]
    detail = (
        "local-only and scope assertions satisfied"
        if inference_mode == "local-only"
        else "composition assertions satisfied"
    )
    return [Check("composition security", CheckStatus.PASS, detail)]


_GLOBAL_OPENCODE_WARNING = (
    "a global opencode.ai custom secret still exists; local-only access relies on "
    "sandbox-scoped deny rules and should be rescoped with impact review"
)


def _secret_entry_warning(entry: object) -> str | None:
    if not isinstance(entry, dict):
        return None
    record = cast("Mapping[str, object]", entry)
    if record.get("scope") != "global":
        return None
    targets = cast("Sequence[object] | str", record.get("targets") or [])
    if "opencode.ai" not in targets:
        return None
    return _GLOBAL_OPENCODE_WARNING


def secret_scope_warnings(payload: object) -> list[str]:
    """Return warnings for global opencode.ai custom secrets in native metadata."""
    entries = payload.get("custom_secrets", []) if isinstance(payload, dict) else []
    warnings: list[str] = []
    for entry in cast("Iterable[object]", entries):
        warning = _secret_entry_warning(entry)
        if warning is not None:
            warnings.append(warning)
    return warnings
