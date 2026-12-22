"""Pure CLI presentation helpers: plan/report/result rendering, printing and confirmation.

Safety note: plan and report text and prompts are redacted before display;
confirmation errors remain entry-point concerns and never mutate state.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Protocol, cast

from sandboxspec.domain.backup import BackupPlan
from sandboxspec.domain.catalog import CatalogEntry
from sandboxspec.domain.environment import NativeEnvFile, SandboxInfo, declared_kits
from sandboxspec.domain.errors import Cancelled
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import (
    ComposedRules,
    PolicyAction,
    PolicyOperation,
    PolicyPlan,
)
from sandboxspec.domain.plan import Plan
from sandboxspec.domain.project import BackupIndexEntry, ProjectSpec, Receipt
from sandboxspec.domain.scaffold import (
    InitSelection,
    ProfileListingRow,
    ScaffoldResult,
    TemplateListingRow,
    TemplateMatch,
    describe_template_matches,
)
from sandboxspec.domain.secrets import display_argv, redact_text
from sandboxspec.domain.security import SecurityIssue
from sandboxspec.domain.settings import SettingChange
from sandboxspec.domain.settings import format_setting_plan as domain_format_setting_plan
from sandboxspec.domain.templates import BootstrapPlan, TemplateChain
from sandboxspec.domain.variables import ResolvedValue
from sandboxspec.domain.verification import VerifyReport

TEMPLATE_LISTING_HEADING = "Available templates:"
PROFILE_LISTING_HEADING = "Available profiles:"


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


def format_init_summary(selection: InitSelection, mount: str) -> str:
    """Render the selected interactive init configuration summary."""
    return "\n".join(
        [
            "Selected init configuration:",
            f"  template: {selection.template}",
            f"  inference: {selection.inference_mode}",
            f"  profiles: {', '.join(selection.profiles)}",
            f"  connection: {selection.connection}",
            f"  workspace mount: {mount}",
        ]
    )


def format_template_detection(
    matches: Sequence[TemplateMatch], top_matches: Sequence[TemplateMatch]
) -> list[str]:
    """Render template detection feedback lines for interactive init."""
    if len(top_matches) == 1:
        item = top_matches[0]
        return [f"Detected template: {item.name} (matched: {', '.join(item.matched)})"]
    if top_matches:
        return [f"Multiple templates match this project: {describe_template_matches(top_matches)}"]
    if not matches:
        return ["No template detection pattern matched this project."]
    return []


def format_template_listing_line(
    index: int,
    entry: CatalogEntry,
    *,
    description: str = "",
    detect_text: str = "",
    error: str | None = None,
) -> str:
    """Render one numbered interactive template listing line."""
    if error is not None:
        return f"  {index}. {entry.name} [{entry.source}] [invalid: {error}]"
    line = f"  {index}. {entry.name} [{entry.source}]"
    if description:
        line += f" {description}"
    return line + detect_text


def format_profile_listing_line(
    index: int,
    entry: CatalogEntry,
    description: str,
    tags: Sequence[str],
) -> str:
    """Render one numbered interactive profile listing line."""
    tag_text = f" [{', '.join(tags)}]" if tags else ""
    line = f"  {index}. {entry.name} [{entry.source}]{tag_text}"
    if description:
        line += f" {description}"
    return line


def format_scaffold(result: ScaffoldResult) -> str:
    """Render the created scaffold files and next steps."""
    lines = [
        f"Initialized project-owned sandbox config for {result.project_name} in "
        f"{result.project_root}",
        f"  template: {result.template}",
        "  profiles: " + ", ".join(result.profiles),
        f"  inference: {result.inference_mode}"
        + (f" ({result.local_endpoint})" if result.local_endpoint else ""),
        f"  workspace mount: {result.workspace_mount}",
        f"  created: {result.manifest}",
        f"  created: {result.environment_file}",
        "",
        "Next steps from the project directory:",
        "  sandboxspec plan       # review the provisioning plan",
        "  sandboxspec provision  # after reviewing the plan and confirming",
    ]
    if result.unseeded_variables:
        lines.extend(
            [
                "",
                "Before running plan, define these variables in "
                f"{result.environment_file}: {', '.join(result.unseeded_variables)}",
            ]
        )
    return "\n".join(lines)


def format_template_list(rows: Sequence[TemplateListingRow]) -> str:
    """Render template listing rows with provenance and detection metadata."""
    lines = ["Templates:"]
    if not rows:
        lines.append("  (none)")
        return "\n".join(lines)
    for row in rows:
        prefix = f"  {row.name:<12} [{row.source}]"
        if row.replaces:
            prefix += f" (replaces {row.replaces})"
        if row.error is not None:
            lines.append(f"{prefix} [invalid: {row.error}]")
            continue
        text = prefix
        if row.description:
            text += f"  {row.description}"
        text += row.detect_text
        lines.append(text)
    return "\n".join(lines)


def format_profile_list(rows: Sequence[ProfileListingRow]) -> str:
    """Render profile listing rows with provenance and descriptions."""
    lines = ["Profiles:"]
    if not rows:
        lines.append("  (none)")
        return "\n".join(lines)
    for row in rows:
        prefix = f"  {row.name:<12} [{row.source}]"
        if row.replaces:
            prefix += f" (replaces {row.replaces})"
        if row.default_for_local_inference:
            prefix += " (default for local inference)"
        if row.error is not None:
            lines.append(f"{prefix} [invalid: {row.error}]")
            continue
        lines.append(f"{prefix}  {row.description}".rstrip())
    return "\n".join(lines)


def format_setting_plan(changes: Sequence[SettingChange]) -> str:
    """Render a redacted host settings plan."""
    return domain_format_setting_plan(changes)


def _format_policy_operation(operation: PolicyOperation) -> list[str]:
    if operation.action == PolicyAction.ADD and operation.rule is not None:
        summary = f"  + {operation.rule.display()}  ({operation.reason})"
    else:
        summary = f"  - revoke {operation.native_rule_id}  ({redact_text(operation.reason)})"
    return [summary, f"      {display_argv(operation.argv)}"]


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
        lines.extend("    " + display_argv(command) for command in plan.commands)
    return "\n".join(lines)


class ProjectPlanContextView(Protocol):
    """Project context fields needed to render provisioning and reconcile plans."""

    @property
    def project(self) -> ProjectSpec:
        """Return the validated project specification."""

    @property
    def template(self) -> TemplateChain:
        """Return the resolved guest template chain."""

    @property
    def files(self) -> Sequence[NativeEnvFile]:
        """Return the ordered native environment layers."""

    @property
    def composed(self) -> ComposedRules:
        """Return the composed network rules."""

    @property
    def mode(self) -> str:
        """Return the project guardrail mode."""

    @property
    def warnings(self) -> Sequence[GuardrailFinding]:
        """Return accepted project warnings."""

    @property
    def security_issues(self) -> Sequence[SecurityIssue]:
        """Return independent composition security issues."""

    @property
    def variable_resolutions(self) -> Mapping[str, ResolvedValue]:
        """Return named variable resolutions used for plan provenance."""

    @property
    def local_endpoint(self) -> str | None:
        """Return the resolved local inference endpoint, if any."""

    @property
    def receipt(self) -> Receipt | None:
        """Return the loaded ownership receipt, if any."""


class ProvisionPlanView(Protocol):
    """Structured service plan inputs needed to build a reviewed provisioning plan."""

    @property
    def context(self) -> ProjectPlanContextView:
        """Return the project context view."""

    @property
    def project_file(self) -> Path:
        """Return the project composition file path."""

    @property
    def project_file_sha256(self) -> str:
        """Return the project file digest displayed in the plan body."""

    @property
    def project_file_fingerprint_sha256(self) -> str:
        """Return the project file digest bound into the plan fingerprint."""

    @property
    def composed_sha256(self) -> str:
        """Return the composed OpenCode JSON digest."""

    @property
    def native_output(self) -> str:
        """Return redacted native environment plan output."""

    @property
    def policy_plan(self) -> PolicyPlan:
        """Return the reviewed network policy plan."""

    @property
    def composed_json(self) -> str:
        """Return canonical serialized composed OpenCode JSON."""

    @property
    def existing_sandbox(self) -> bool:
        """Return whether a named sandbox already exists."""

    @property
    def template_fingerprint(self) -> str:
        """Return the template fingerprint bound into the plan."""

    @property
    def kits_fingerprint(self) -> str:
        """Return the declared kits fingerprint bound into the plan."""

    @property
    def warnings_fingerprint(self) -> str:
        """Return the accepted warnings fingerprint bound into the plan."""

    @property
    def security_fingerprint(self) -> str:
        """Return the composition security issue fingerprint bound into the plan."""


class ReconcilePlanView(Protocol):
    """Structured service plan inputs needed to build a reviewed reconciliation plan."""

    @property
    def context(self) -> ProjectPlanContextView:
        """Return the project context view."""

    @property
    def info(self) -> SandboxInfo:
        """Return the inspected existing sandbox state."""

    @property
    def warnings(self) -> Sequence[GuardrailFinding]:
        """Return project and inspection warnings accepted in warn mode."""

    @property
    def policy_plan(self) -> PolicyPlan:
        """Return the reviewed network policy plan."""

    @property
    def composed_json(self) -> str:
        """Return canonical serialized composed OpenCode JSON."""

    @property
    def composed_sha256(self) -> str:
        """Return the composed OpenCode JSON digest."""

    @property
    def reasons(self) -> Sequence[str]:
        """Return recreation-required difference reasons."""

    @property
    def project_file_sha256(self) -> str:
        """Return the project file digest bound into the plan."""

    @property
    def template_fingerprint(self) -> str:
        """Return the template fingerprint bound into the plan."""

    @property
    def kits_fingerprint(self) -> str:
        """Return the declared kits fingerprint bound into the plan."""

    @property
    def warnings_fingerprint(self) -> str:
        """Return the accepted warnings fingerprint bound into the plan."""


class RestorePlanView(Protocol):
    """Structured service plan inputs needed to build a reviewed restore plan."""

    @property
    def backup_id(self) -> str:
        """Return the backup ID bound into the plan body and fingerprint."""

    @property
    def source_project(self) -> object:
        """Return the source project name recorded in the backup manifest."""

    @property
    def target_name(self) -> str:
        """Return the target project name bound into the plan fingerprint."""

    @property
    def target_workspace(self) -> str:
        """Return the target guest workspace directory."""

    @property
    def entry(self) -> BackupIndexEntry:
        """Return the backup index entry carrying the archive directory."""

    @property
    def native_output(self) -> str:
        """Return redacted native environment plan output."""

    @property
    def archive_sha256(self) -> object:
        """Return the archived backup digest bound into the plan fingerprint."""


class RemovePlanView(Protocol):
    """Structured service plan inputs needed to build a reviewed removal plan."""

    @property
    def name(self) -> str:
        """Return the project and sandbox name being removed."""

    @property
    def sandbox(self) -> SandboxInfo:
        """Return the inspected existing sandbox identity and state."""

    @property
    def latest(self) -> BackupIndexEntry | None:
        """Return the latest backup index entry, if any."""

    @property
    def warnings(self) -> Sequence[str]:
        """Return backup safety warnings accepted by explicit override."""

    @property
    def host_workspace(self) -> str | None:
        """Return the host workspace root when the project uses a host mount."""


def _format_warnings(
    warnings: Sequence[GuardrailFinding],
) -> list[str]:
    if not warnings:
        return ["Risk warnings: (none)"]
    return ["Risk warnings:", *[f"  WARN {finding.display()}" for finding in warnings]]


def _format_declared_kits(context: ProjectPlanContextView) -> list[str]:
    declarations = declared_kits(context.files)
    if not declarations:
        return ["Declared kits: (none)"]
    lines = ["Declared kits:"]
    for item in declarations:
        rendered = json.dumps(item["entries"], sort_keys=True, default=str)
        lines.append(f"  - {item['environment_file']}: {rendered}")
    return lines


def _format_workspace_contract(context: ProjectPlanContextView) -> list[str]:
    workspace = context.project.workspace
    if workspace.mount == "host":
        return [
            f"Workspace mount: host ({workspace.directory})",
            "  WARN host-mounted workspace: the guest agent can modify host project files; "
            "backups skip source and restore is unavailable",
        ]
    return [f"Workspace mount: mountless ({workspace.directory})"]


def _display_local_endpoint(context: ProjectPlanContextView) -> str:
    if context.local_endpoint is None:
        return "(not configured)"
    resolution = context.variable_resolutions.get("project.inference.local.endpoint")
    if resolution is not None:
        return resolution.display()
    return context.local_endpoint


def _guest_recipe_lines(context: ProjectPlanContextView) -> list[str]:
    if not context.template.recipes:
        return []
    return [
        "Guest recipes:",
        *[f"  - [{recipe.user}] {' '.join(recipe.argv)}" for recipe in context.template.recipes],
    ]


def _inference_lines(context: ProjectPlanContextView) -> list[str]:
    inference = context.project.inference
    lines = [
        "Inference:",
        f"  mode: {inference.mode}",
        f"  allow_hosted_data_transfer: {str(inference.allow_hosted_data_transfer).lower()}",
    ]
    if not context.local_endpoint:
        return [*lines, "  local endpoint: (not configured)"]
    lines.append(f"  local endpoint: {context.local_endpoint}")
    if "project.inference.local.endpoint" in context.variable_resolutions:
        template = context.variable_resolutions["project.inference.local.endpoint"].template
        lines.append(f"    template: {template}")
    return lines


def _resolved_variable_lines(context: ProjectPlanContextView) -> list[str]:
    if not (context.composed.resolutions or context.variable_resolutions):
        return []
    return [
        "Resolved sbxenv variables:",
        *[
            f"  {where}: {resolution.display()}"
            for where, resolution in context.composed.resolutions
        ],
        *[
            f"  {where}: {resolution.display()}"
            for where, resolution in context.variable_resolutions.items()
            if where != "project.inference.local.endpoint"
        ],
    ]


def _security_assertion_lines(context: ProjectPlanContextView) -> list[str]:
    if not context.security_issues:
        return ["  = composition assertions passed"]
    return [f"  ! [{issue.code}] {issue.message}" for issue in context.security_issues]


def build_provision_plan(view: ProvisionPlanView) -> Plan:
    """Build the reviewed project provisioning plan from service plan inputs."""
    context = view.context
    policy_text = format_policy_plan(view.policy_plan)
    lines = [
        f"Project: {context.project.name}",
        f"Project file: {view.project_file} sha256={view.project_file_sha256}",
        f"Guardrail mode: {context.mode}",
        *_format_workspace_contract(context),
        *_format_warnings(context.warnings),
        *_format_declared_kits(context),
        f"Template: {context.project.template} (chain: {' -> '.join(context.template.order)})",
        "Native environment files:",
        *[f"  - {env.reference} sha256={env.sha256}" for env in context.files],
        "",
        "Native `sbx env plan` output:",
        view.native_output or "(no output)",
        "",
        "Guest packages: " + (", ".join(context.template.packages) or "(none)"),
        "Guest checks:",
        *[f"  - {' '.join(check.argv)}" for check in context.template.checks],
        *_guest_recipe_lines(context),
        "",
        policy_text,
        "",
        f"OpenCode files: {', '.join(context.project.opencode.files)}",
        f"OpenCode composed JSON sha256={view.composed_sha256}",
        f"OpenCode connection strategy: {context.project.opencode.connection}",
        f"  local provider baseURL: {_display_local_endpoint(context)}",
        "",
        *_inference_lines(context),
        *_resolved_variable_lines(context),
        "",
        "Independent composition security assertions:",
        *_security_assertion_lines(context),
        "",
        f"Existing sandbox: {'yes' if view.existing_sandbox else 'no'}",
        f"Receipt: {'present' if context.receipt else 'absent'}",
    ]
    return Plan.build(
        "Project provisioning plan",
        lines,
        view.project_file_fingerprint_sha256,
        *(env.sha256 for env in context.files),
        view.native_output,
        policy_text,
        view.composed_json,
        view.template_fingerprint,
        view.security_fingerprint,
        context.mode,
        view.kits_fingerprint,
        view.warnings_fingerprint,
    )


def _recreation_lines(reasons: Sequence[str]) -> list[str]:
    if not reasons:
        return ["No recreation-required difference detected for supported mutable changes."]
    return ["Recreation/migration required:", *[f"  ! {reason}" for reason in reasons]]


def build_reconcile_plan(view: ReconcilePlanView) -> tuple[Plan, list[str]]:
    """Build the reviewed reconciliation plan and recreation reasons from service inputs."""
    context = view.context
    policy_text = format_policy_plan(view.policy_plan)
    reasons = list(view.reasons)
    lines = [
        f"Reconcile project: {context.project.name} ({view.info.id})",
        f"Sandbox state: {view.info.state}",
        f"Guardrail mode: {context.mode}",
        *_format_workspace_contract(context),
        *_format_warnings(view.warnings),
        *_format_declared_kits(context),
        "",
        *_recreation_lines(reasons),
        "",
        policy_text,
        "",
        f"OpenCode composed JSON sha256={view.composed_sha256}",
        "Guest template packages: " + (", ".join(context.template.packages) or "(none)"),
        "",
        "This command never runs `sbx env rm` followed by create.",
    ]
    plan = Plan.build(
        "Project reconciliation plan",
        lines,
        view.project_file_sha256,
        *(env.sha256 for env in context.files),
        policy_text,
        view.composed_json,
        view.template_fingerprint,
        "".join(reasons),
        context.mode,
        view.kits_fingerprint,
        view.warnings_fingerprint,
    )
    return plan, reasons


def build_restore_plan(view: RestorePlanView) -> Plan:
    """Build the reviewed project restore plan from service plan inputs."""
    body = [
        f"Restore backup {view.backup_id}",
        f"Source project: {view.source_project}",
        f"Target project: {view.target_name}",
        f"Target workspace: {view.target_workspace}",
        f"Archive: {view.entry.path}/backup.tar.gz",
        "Native target environment plan:",
        view.native_output or "(no output)",
        "",
        "Restore re-applies current trusted policy and configuration, not old policy.",
        "Archived files are validated on the host and extracted only inside the guest workspace.",
    ]
    return Plan.build(
        "Restore plan",
        body,
        view.backup_id,
        view.target_name,
        view.native_output,
        view.archive_sha256,
    )


def build_remove_plan(view: RemovePlanView) -> Plan:
    """Build the reviewed project removal plan from service plan inputs."""
    warnings = list(view.warnings)
    lines = [
        f"Removal plan for {view.name}",
        f"  Native identity: {view.sandbox.name} ({view.sandbox.id}), state {view.sandbox.state}",
        f"  Latest backup: {view.latest.backup_id if view.latest else 'NONE'}",
        *(
            [f"  Override: {warning}" for warning in warnings]
            if warnings
            else ["  Backup: complete manifest present; restore-test status must still be reviewed"]
        ),
        *(
            [f"  Host workspace: {view.host_workspace} (not modified or deleted)"]
            if view.host_workspace is not None
            else []
        ),
        "  Native commands: sbx stop NAME; sbx env rm --name NAME <explicit files>",
        "  Global credential bindings are not pruned automatically.",
    ]
    return Plan.build(
        "Removal plan",
        lines,
        view.name,
        view.sandbox.id,
        str(view.latest),
    )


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


def format_backup_plan(plan: BackupPlan) -> str:
    """Render a human-readable backup plan without the volatile ID."""
    lines = [
        "Backup plan (backup ID is generated at apply time)",
        f"  Project: {plan.project}",
        f"  Sandbox: {plan.sandbox.name} ({plan.sandbox.id}), state {plan.sandbox.state}",
        f"  Workspace: {plan.workspace}",
        (
            "  Workspace mount: host (source not archived; host owns source)"
            if plan.workspace_mount == "host"
            else "  Workspace mount: mountless"
        ),
        f"  Categories: {', '.join(plan.categories)}",
        f"  Sessions: {plan.session_count}",
    ]
    lines.extend(f"  WARNING: {redact_text(warning)}" for warning in plan.warnings)
    return "\n".join(lines)


def format_backup_staging_lines(plan: BackupPlan) -> list[str]:
    """Render the reviewed native staging steps for a backup plan."""
    if plan.workspace_mount == "host":
        return [
            "Native staging command:",
            "  workspace source not archived (host-owned); no guest tar or sbx cp source copy",
            "  native OpenCode session exports (if available)",
            "  host-generated manifest and category metadata (no source archive)",
        ]
    return [
        "Native staging command:",
        "  guest tar (read-only workspace) -> sbx cp -> host staging",
        "  native OpenCode session exports (if available)",
        "  host-generated manifest, SHA-256 hashes and archive safety validation",
    ]


def build_backup_plan_lines(plan: BackupPlan) -> list[str]:
    """Build the exact reviewed backup plan body lines for digest binding."""
    return [format_backup_plan(plan), "", *format_backup_staging_lines(plan)]


def format_report(report: VerifyReport) -> str:
    """Render a verification report with redacted warning lines."""
    lines = [f"Verification report for {report.project}:"]
    lines.extend(f"  [{check.status}] {check.name}: {check.detail}" for check in report.checks)
    lines.extend(f"  WARNING: {redact_text(warning)}" for warning in report.warnings)
    return "\n".join(lines)


class BackupCompletionView(Protocol):
    """Minimal backup result shape needed by backup completion output formatting."""

    @property
    def backup_id(self) -> str:
        """Return the completed backup identifier."""

    @property
    def directory(self) -> object:
        """Return the completed backup directory."""

    @property
    def archive_sha256(self) -> str | None:
        """Return the archive digest, or None for host-skipped backups."""

    @property
    def session_ids(self) -> Sequence[str]:
        """Return exported session identifiers."""


def format_backup_completion(result: BackupCompletionView) -> str:
    """Render the backup completion summary block with its leading blank line."""
    lines = [
        "",
        f"Backup complete: {result.backup_id}",
        f"Directory: {result.directory}",
    ]
    if result.archive_sha256:
        lines.append(f"Archive sha256: {result.archive_sha256}")
    else:
        lines.append("Archive: not created (host-owned workspace source skipped)")
    lines.append(f"Sessions exported: {len(result.session_ids)}")
    lines.append("Restore status: not-run. A checksum is not a tested recovery.")
    return "\n".join(lines)


def format_guardrail_warning(finding: GuardrailFinding) -> str:
    """Render one guardrail finding as an unindented warning line."""
    return f"WARNING: {finding.display()}"


def format_guardrail_warnings(findings: Sequence[GuardrailFinding]) -> list[str]:
    """Render guardrail findings as warning lines in order."""
    return [format_guardrail_warning(finding) for finding in findings]


class ProvisionResultView(Protocol):
    """Minimal provision result shape needed by result output formatting."""

    @property
    def sandbox_id(self) -> str:
        """Return the provisioned sandbox identifier."""

    @property
    def warnings(self) -> Sequence[GuardrailFinding]:
        """Return accepted warnings in display order."""

    @property
    def inherited_rule_ids(self) -> Sequence[str]:
        """Return observed inherited/kit policy rule identifiers."""


class ReconcileResultView(Protocol):
    """Minimal reconcile result shape needed by result output formatting."""

    @property
    def warnings(self) -> Sequence[GuardrailFinding]:
        """Return accepted warnings in display order."""

    @property
    def inherited_rule_ids(self) -> Sequence[str]:
        """Return observed inherited/kit policy rule identifiers."""


def _inherited_rule_line(rule_ids: Sequence[str]) -> str:
    return "Inherited/kit policy rules observed (not owned): " + ", ".join(rule_ids)


def format_provision_result(project_name: str, result: ProvisionResultView) -> str:
    """Render the provision completion block with warnings and inherited policy."""
    lines = ["", f"Provisioned {project_name} ({result.sandbox_id})."]
    lines.extend(format_guardrail_warnings(result.warnings))
    if result.inherited_rule_ids:
        lines.append(_inherited_rule_line(result.inherited_rule_ids))
    lines.append("Live GUI and functional acceptance remain operator-run steps.")
    return "\n".join(lines)


def format_reconcile_result(project_name: str, result: ReconcileResultView) -> str:
    """Render the reconcile completion block with warnings and inherited policy."""
    lines = ["", f"Reconciled supported mutable changes for {project_name}."]
    lines.extend(format_guardrail_warnings(result.warnings))
    if result.inherited_rule_ids:
        lines.append(_inherited_rule_line(result.inherited_rule_ids))
    return "\n".join(lines)


class RemovalResultView(Protocol):
    """Minimal removal result shape needed by removal output formatting."""

    @property
    def project(self) -> str:
        """Return the removed project name."""


def format_remove_result(result: RemovalResultView) -> str:
    """Render the post-removal confirmation block."""
    return f"\nRemoved {result.project}. Backups and audit evidence were retained."


class RestoreResultView(Protocol):
    """Minimal restore result shape needed by restore output formatting."""

    @property
    def backup_id(self) -> str:
        """Return the restored backup identifier."""

    @property
    def target_name(self) -> str:
        """Return the restored target project name."""

    @property
    def sandbox_id(self) -> str:
        """Return the created target sandbox identifier."""


def format_restore_result(result: RestoreResultView) -> str:
    """Render the restore completion block."""
    return "\n".join(
        [
            "",
            f"Restored {result.backup_id} into {result.target_name} ({result.sandbox_id}).",
            "Restore is not verified until tests, hashes and application checks pass.",
        ]
    )


def format_evidence_line(path: str | Path) -> str:
    """Render the verification evidence path line."""
    return f"Evidence: {path}"


class ConnectPlanView(Protocol):
    """Project connection fields needed to render summary and desktop guidance."""

    @property
    def name(self) -> str:
        """Return the project and sandbox name."""

    @property
    def sandbox(self) -> SandboxInfo:
        """Return the inspected sandbox identity and state."""

    @property
    def workspace_directory(self) -> str:
        """Return the canonical workspace directory shown to the user."""

    @property
    def workspace_mount(self) -> str:
        """Return the project workspace mount kind."""


class ManagedServicePlanView(Protocol):
    """Managed guest service plan fields needed to render the command preview."""

    @property
    def sandbox(self) -> str:
        """Return the sandbox name the managed service is configured on."""

    @property
    def guest_port(self) -> int:
        """Return the guest loopback service port."""

    @property
    def host_port(self) -> int:
        """Return the Mac loopback forwarding port."""

    @property
    def commands(self) -> Sequence[Sequence[str]]:
        """Return the reviewed guest service setup command argv vectors."""


def format_connect_identity_warning(finding: GuardrailFinding) -> str:
    """Render one inspected identity warning line for the connect command."""
    return format_guardrail_warning(finding)


def format_connect_identity_warnings(
    findings: Sequence[GuardrailFinding],
) -> list[str]:
    """Render inspected identity warning lines in inspection order."""
    return format_guardrail_warnings(findings)


def format_connect_summary(plan: ConnectPlanView) -> list[str]:
    """Render the sandbox identity, workspace and optional host mount summary."""
    sandbox = plan.sandbox
    lines = [
        f"Sandbox {sandbox.name} ({sandbox.id}) is {sandbox.state}.",
        f"Canonical workspace: {plan.workspace_directory}",
    ]
    if plan.workspace_mount == "host":
        lines.append("Workspace mount: host (guest edits affect the host project directory).")
    return lines


def format_managed_service_preview(plan: ManagedServicePlanView) -> list[str]:
    """Render the managed service preview commands without changing any state."""
    lines = ["Managed service plan (no changes made):"]
    lines.extend(f"  {' '.join(command)}" for command in plan.commands)
    lines.extend(
        [
            "  # then forward from the Mac:",
            (
                "  ssh -N -o ForwardAgent=no -o ExitOnForwardFailure=yes "
                f"-L 127.0.0.1:{plan.host_port}:127.0.0.1:{plan.guest_port} "
                f"{plan.sandbox}.sbx"
            ),
        ]
    )
    return lines


def format_connect_desktop_strategy() -> str:
    """Render the desktop SSH strategy announcement line."""
    return "Native desktop SSH strategy selected. No tunnel or service was started."


def format_connect_desktop_warnings(issues: Sequence[str]) -> list[str]:
    """Render indented desktop SSH inspection warnings."""
    return [f"  WARNING: {issue}" for issue in issues]


def format_connect_desktop_guidance(plan: ConnectPlanView) -> list[str]:
    """Render OpenCode Desktop, VS Code and terminal connection guidance."""
    return [
        "OpenCode Desktop: add/select the remote SSH host and open the canonical workspace above.",
        "VS Code:",
        f"  code --remote ssh-remote+{plan.name}.sbx {plan.workspace_directory}",
        "Terminal:",
        f"  ssh -o ForwardAgent=no {plan.name}.sbx",
    ]


def format_connect_managed_apply_guidance() -> str:
    """Render the post-apply pairing guidance for the managed service strategy."""
    return "Do not use `opencode pair --remote`; pair locally only if Desktop SSH is not selected."


def format_discover_evidence_lines(
    path: str | Path,
    records: Sequence[Mapping[str, object]],
) -> list[str]:
    """Render discovery evidence output lines with statuses and redacted argv."""
    lines = [f"Read-only discovery evidence written to {path}"]
    for record in records:
        status = record.get("returncode", record.get("status", "?"))
        argv = cast(Sequence[str], record["argv"])
        lines.append(f"  {status!s:>3}  {display_argv(argv)}")
    lines.extend(
        [
            "",
            "No settings, policies, secrets, sandboxes or sessions were changed.",
        ]
    )
    return lines


def format_config_path_output(root: str | Path, *, exists: bool) -> list[str]:
    """Render the user configuration directory path and existence line."""
    return [str(root), f"exists: {'yes' if exists else 'no'}"]


def format_config_seed_output(root: str | Path, created: Sequence[str | Path]) -> list[str]:
    """Render the seeded user configuration paths and next-step guidance."""
    lines = [f"Seeded user configuration in {root}:"]
    lines.extend(f"  - {path}" for path in created)
    lines.append(
        "Review and edit the files, then run `sandboxspec host plan` or "
        "`sandboxspec plan` in a project."
    )
    return lines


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
