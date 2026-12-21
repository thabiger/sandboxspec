"""Pure CLI presentation helpers: plan/result rendering, printing and confirmation.

Safety note: plan text and prompts are redacted before display; confirmation
errors remain entry-point concerns and never mutate state.
"""

from __future__ import annotations

import shlex
import sys
from collections.abc import Sequence
from typing import Protocol

from sandboxspec.domain.errors import Cancelled
from sandboxspec.domain.network import PolicyAction, PolicyOperation, PolicyPlan
from sandboxspec.domain.plan import Plan
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.settings import SettingChange
from sandboxspec.domain.templates import BootstrapPlan


class HostIssueView(Protocol):
    """Minimal issue shape needed by host baseline output formatters."""

    @property
    def code(self) -> str:
        """Return the stable issue code."""

    @property
    def message(self) -> str:
        """Return the human-readable issue message."""


class HostApplyResultView(Protocol):
    """Minimal apply result shape needed by host baseline output formatting."""

    @property
    def applied(self) -> Sequence[object]:
        """Return applied change records."""

    @property
    def skipped(self) -> Sequence[object]:
        """Return skipped change records."""

    @property
    def restart_required(self) -> bool:
        """Return whether a daemon restart is required."""

    @property
    def post_issues(self) -> Sequence[HostIssueView]:
        """Return post-apply assertion issues."""

    @property
    def evidence_path(self) -> object:
        """Return the written evidence path."""


def _display_argv(argv: Sequence[str]) -> str:
    return redact_text(shlex.join(list(argv)))


def format_setting_plan(changes: Sequence[SettingChange]) -> str:
    """Render a redacted host settings plan."""
    lines: list[str] = []
    if not changes:
        return "No host settings changes."
    for change in changes:
        if change.effective_unchanged:
            marker = "="
            detail = "already effective"
        else:
            marker = "~"
            detail = f"{change.current!r} -> {change.desired!r}"
        lines.append(f"  {marker} {change.key}: {detail} (source: {change.source})")
        if change.blocked_reason:
            lines.append(f"      BLOCKED: {redact_text(change.blocked_reason)}")
        if change.requires_restart and not change.effective_unchanged:
            lines.append("      requires daemon restart after apply")
        lines.append(f"      {_display_argv(change.argv)}")
    return "\n".join(lines)


def _format_policy_operation(operation: PolicyOperation) -> list[str]:
    if operation.action == PolicyAction.ADD and operation.rule is not None:
        summary = f"  + {operation.rule.display()}  ({operation.reason})"
    else:
        summary = f"  - revoke {operation.native_rule_id}  ({redact_text(operation.reason)})"
    return [summary, f"      {_display_argv(operation.argv)}"]


def _policy_operation_lines(plan: PolicyPlan) -> list[str]:
    lines: list[str] = []
    if not plan.operations:
        lines.append("  No managed policy changes.")
    for operation in plan.operations:
        lines.extend(_format_policy_operation(operation))
    return lines


def _policy_satisfied_lines(plan: PolicyPlan) -> list[str]:
    if not plan.satisfied:
        return []
    return ["  Already effective:", *(f"    = {rule.display()}" for rule in plan.satisfied)]


def _policy_suppressed_lines(plan: PolicyPlan) -> list[str]:
    if not plan.suppressed_allows:
        return []
    return [
        "  Allowed by a profile but suppressed by an explicit deny:",
        *(f"    ! {rule.display()}" for rule in plan.suppressed_allows),
    ]


def _policy_unmanaged_lines(plan: PolicyPlan) -> list[str]:
    if not plan.unmanaged:
        return []
    return [
        "  Unmanaged sandbox-scoped rules (drift, not auto-adopted or deleted):",
        *(
            f"    ? {rule.id} {rule.decision} {', '.join(rule.resources)}"
            for rule in plan.unmanaged
        ),
    ]


def _policy_inherited_lines(plan: PolicyPlan) -> list[str]:
    if not plan.inherited:
        return []
    lines = ["  Inherited/kit rules observed (not owned by this automation):"]
    for rule in plan.inherited:
        resources = ", ".join(rule.resources)
        lines.append(f"    i {rule.name or rule.id} [{rule.origin}]: {rule.decision} {resources}")
    return lines


def _policy_conflict_lines(plan: PolicyPlan) -> list[str]:
    if not plan.conflicts:
        return []
    return [
        "  Conflicts requiring review:",
        *(f"    ! {redact_text(conflict)}" for conflict in plan.conflicts),
    ]


def _policy_override_lines(plan: PolicyPlan) -> list[str]:
    if not plan.overrides:
        return []
    return [
        "  Explicit denies that supersede inherited/kit allows:",
        *(f"    > {redact_text(override)}" for override in plan.overrides),
    ]


def format_policy_plan(plan: PolicyPlan) -> str:
    """Render a policy plan with operations, drift and overrides."""
    sections = [
        [f"Network policy plan for sandbox {plan.sandbox}:"],
        _policy_operation_lines(plan),
        _policy_satisfied_lines(plan),
        _policy_suppressed_lines(plan),
        _policy_unmanaged_lines(plan),
        _policy_inherited_lines(plan),
        _policy_conflict_lines(plan),
        _policy_override_lines(plan),
    ]
    return "\n".join(line for section in sections for line in section)


def format_bootstrap_plan(plan: BootstrapPlan) -> str:
    """Render a human-readable guest bootstrap plan."""
    lines = [
        f"Guest bootstrap plan for {plan.sandbox}:",
        f"  OS: {plan.guest.os_pretty} ({plan.guest.os_id} "
        f"{plan.guest.os_version}, {plan.guest.arch})",
        f"  User: {plan.guest.user} ({plan.guest.uid}), home {plan.guest.home}",
    ]
    if plan.packages:
        lines.append("  Packages: " + ", ".join(plan.packages))
    if plan.checks:
        lines.append("  Checks:")
        lines.extend("    " + " ".join(check.argv) for check in plan.checks)
    if plan.recipes:
        lines.append("  Reviewed guest recipes:")
        lines.extend(f"    [{recipe.user}] " + " ".join(recipe.argv) for recipe in plan.recipes)
    if plan.commands:
        lines.append("  Native commands:")
        lines.extend("    " + _display_argv(command) for command in plan.commands)
    return "\n".join(lines)


def format_plan(title: str, body: str, *, digest: str | None = None) -> str:
    """Render a reviewed plan title, redacted body and optional confirmation hash."""
    lines = [f"== {title} ==", redact_text(body.rstrip())]
    if digest:
        lines.extend(["", f"plan hash: {digest}", f"apply with: --confirm-hash {digest}"])
    return "\n".join(lines)


def format_host_plan(plan: Plan) -> str:
    """Render the reviewed host baseline plan with its confirmation hash."""
    return format_plan(plan.title, plan.body, digest=plan.digest)


def format_host_check_output(issues: Sequence[HostIssueView]) -> str:
    """Render the host baseline check result and issue lines."""
    if not issues:
        return "Host baseline checks passed."
    return "\n".join(f"[{issue.code}] {issue.message}" for issue in issues)


def format_host_apply_output(result: HostApplyResultView) -> str:
    """Render the host baseline apply summary, evidence path and post-assertions."""
    lines = [
        f"\nApplied {len(result.applied)} setting change(s); skipped {len(result.skipped)}.",
        f"Evidence: {result.evidence_path}",
    ]
    if result.restart_required:
        lines.append(
            "A daemon restart is required: review the affected projects, then run "
            "`sbx daemon restart`."
        )
    if result.post_issues:
        lines.extend(f"[{issue.code}] {issue.message}" for issue in result.post_issues)
    else:
        lines.append("Host baseline assertions passed.")
    return "\n".join(lines)


def print_plan(title: str, body: str, *, digest: str | None = None) -> None:
    """Print a redacted plan body and optional confirmation digest."""
    sys.stdout.write(format_plan(title, body, digest=digest) + "\n")


def require_confirmation(
    *,
    digest: str,
    provided_hash: str | None,
    prompt: str,
    typed_value: str | None = None,
) -> None:
    """Bind a noninteractive apply to the exact reviewed plan, or ask interactively."""
    if provided_hash:
        if provided_hash != digest:
            raise Cancelled("confirmation hash does not match the current reviewed plan")
        return
    if not sys.stdin.isatty():
        raise Cancelled(
            "interactive confirmation is unavailable; rerun with the exact --confirm-hash"
        )
    sys.stdout.write("\n")
    sys.stdout.write(redact_text(prompt) + "\n")
    if typed_value:
        sys.stdout.write(f"type this exact value to continue: {typed_value}\n")
        answer = input("> ").strip()
        if answer != typed_value:
            raise Cancelled("typed confirmation did not match")
        return
    answer = input(f"type the first 12 characters of plan hash {digest[:12]} to continue: ").strip()
    if answer != digest[:12]:
        raise Cancelled("plan hash confirmation did not match")
