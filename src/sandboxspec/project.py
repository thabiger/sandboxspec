"""Reusable project planning, provisioning, reconciliation and receipts.

Scripts provide presentation, confirmation and exit status. This module owns
the project workflow so reconcile, restore and verify do not import private
helpers from another script.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import shutil
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlparse

from sandboxspec import config
from sandboxspec.adapters import catalog_repository, config_files
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.opencode_store import OpenCodeStore, write_composed_config
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import environment as environment_domain
from sandboxspec.domain import network as network_domain
from sandboxspec.domain import plan as plan_model
from sandboxspec.domain import security as security_domain
from sandboxspec.domain import settings as settings_domain
from sandboxspec.domain import values, variables
from sandboxspec.domain.catalog import PlatformSpec, SecretCatalog
from sandboxspec.domain.errors import ConfigError, ConflictError, SecurityBlock
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.project import ProjectSpec, Receipt
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.templates import (
    BootstrapResult,
    TemplateChain,
    load_template_chain,
)
from sandboxspec.domain.variables import ResolvedValue
from sandboxspec.entrypoints.presentation import format_policy_plan
from sandboxspec.services import policy_reconciliation
from sandboxspec.services.guest_bootstrap import GuestBootstrapService

MIN_FREE_DISK_GIB = 5
logger = logging.getLogger(__name__)


@dataclass
class ProjectContext:
    """Fully loaded trusted context for one project."""

    root: Path
    platform: PlatformSpec
    project: ProjectSpec
    state: StateStore
    runner: Runner
    files: list[environment_domain.NativeEnvFile]
    template: TemplateChain
    composed: network_domain.ComposedRules
    secrets_catalog: SecretCatalog
    opencode_config: dict[str, Any]
    security_issues: list[security_domain.SecurityIssue]
    receipt: Receipt | None
    project_root: Path | None = None
    mode: str = "enforced"
    warnings: list[GuardrailFinding] = field(default_factory=list)
    variables: dict[str, str] = field(default_factory=dict)
    variable_resolutions: dict[str, ResolvedValue] = field(default_factory=dict)
    local_endpoint: str | None = None


@dataclass
class ProvisionResult:
    """Result of a successful project provision and commission."""

    sandbox_id: str
    policy_result: network_domain.PolicyApplyResult | None
    bootstrap: BootstrapResult
    adopted_rule_ids: list[str] = field(default_factory=list)
    status: str = "commissioned"
    warnings: list[GuardrailFinding] = field(default_factory=list)
    inherited_rule_ids: list[str] = field(default_factory=list)


@dataclass
class ReconcileResult:
    """Result of a successful mutable project reconciliation."""

    sandbox_id: str
    policy_result: network_domain.PolicyApplyResult | None
    bootstrap: BootstrapResult
    adopted_rule_ids: list[str] = field(default_factory=list)
    status: str = "reconciled"
    warnings: list[GuardrailFinding] = field(default_factory=list)
    inherited_rule_ids: list[str] = field(default_factory=list)


def _source_for(catalog_root: Path, project_root: Path | None) -> dict[str, str]:
    root = Path(project_root) if project_root is not None else Path(catalog_root)
    return {
        "layout": "workspace" if project_root is not None else "legacy",
        "project_root": str(root.resolve()),
    }


def project_source(context: ProjectContext) -> dict[str, str]:
    """Return provenance for the project-owned or legacy configuration."""
    return _source_for(context.root, context.project_root)


def load_context(
    project_name: str | None,
    *,
    root: Path,
    state: StateStore,
    runner: Runner,
    project_root: Path | None = None,
) -> ProjectContext:
    """Load all trusted project inputs and the current receipt."""
    repository = catalog_repository.CatalogRepository(root, settings=config.current_settings())
    platform = repository.platform()
    project = repository.project(project_name, project_root=project_root)
    mode = project.security.mode
    files = SbxEnvironmentGateway(runner, catalog=repository).load_composition(
        project, project_root=project_root
    )
    warnings = [finding for env in files for finding in env.warnings]
    template = load_template_chain(repository, project.template, project_root=project_root)
    project_variables = environment_domain.collect_variables(files)
    variable_resolutions: dict[str, ResolvedValue] = {}
    local_endpoint: str | None = None
    local_inference = project.inference.local
    resolved_variables = dict(project_variables)
    if local_inference is not None:
        endpoint_info = variables.resolve_with_info(
            local_inference.endpoint,
            project_variables,
            "project.inference.local.endpoint",
        )
        normalized_endpoint, destination = values.normalize_inference_endpoint(
            endpoint_info.resolved,
            "project.inference.local.endpoint",
            parse_url=urlparse,
        )
        local_endpoint = normalized_endpoint
        updated_local = dataclasses.replace(local_inference, endpoint=local_endpoint)
        project = dataclasses.replace(
            project,
            inference=dataclasses.replace(project.inference, local=updated_local),
        )
        if endpoint_info.template != endpoint_info.resolved or endpoint_info.names:
            variable_resolutions["project.inference.local.endpoint"] = endpoint_info
        resolved_variables[variables.LOCAL_ENDPOINT_VAR] = local_endpoint
        resolved_variables[variables.LOCAL_DESTINATION_VAR] = destination
    composed = policy_reconciliation.compose_profiles(
        policy_reconciliation.ProfileCompositionRequest(
            profiles=repository,
            profile_names=project.network.profiles,
            project_allow=project.network.allow,
            project_deny=project.network.deny,
            project_root=project_root,
            variables=resolved_variables,
        )
    )
    secrets_catalog = repository.secrets_catalog()
    opencode_config = OpenCodeStore(repository).compose_config(
        project.opencode.files,
        local_endpoint=local_endpoint,
        inference_mode=project.inference.mode,
        project_root=project_root,
        variables=resolved_variables,
    )
    issues = security_domain.check_composition_security(
        project, composed, secrets_catalog=secrets_catalog
    )
    receipt = state.read_receipt(project.name)
    source = _source_for(root, project_root)
    recorded = receipt.source if receipt is not None else None
    if isinstance(recorded, Mapping) and recorded.get("project_root") != source["project_root"]:
        raise ConflictError(
            f"project name {project.name!r} is already recorded for another project root: "
            f"{recorded.get('project_root')}; choose a different project name"
        )
    context = ProjectContext(
        root=root,
        platform=platform,
        project=project,
        state=state,
        runner=runner,
        files=files,
        template=template,
        composed=composed,
        secrets_catalog=secrets_catalog,
        opencode_config=opencode_config,
        security_issues=issues,
        receipt=receipt,
        project_root=project_root,
        mode=mode,
        warnings=warnings,
        variables=resolved_variables,
        variable_resolutions=variable_resolutions,
        local_endpoint=local_endpoint,
    )
    logger.info(
        "loaded project context: project=%s mode=%s root=%s receipt=%s",
        project.name,
        mode,
        source["project_root"],
        "present" if receipt else "absent",
    )
    return context


def project_path(context: ProjectContext) -> Path:
    """Return the legacy or project-owned composition file path."""
    if context.project_root is not None:
        return catalog_repository.workspace_manifest_path(context.project_root)
    return context.root / "projects" / f"{context.project.name}.yaml"


def opencode_json(context: ProjectContext) -> str:
    """Return the canonical serialized composed OpenCode config."""
    return json.dumps(context.opencode_config, indent=2, sort_keys=True)


def _network_fingerprint(composed: network_domain.ComposedRules) -> str:
    payload = {
        "allows": [list(rule.identity()) for rule in composed.allows],
        "denies": [list(rule.identity()) for rule in composed.denies],
        "suppressed": [list(rule.identity()) for rule in composed.suppressed_allows],
        "origins": {
            str(key): value
            for key, value in sorted(composed.origins.items(), key=lambda item: str(item[0]))
        },
    }
    return json.dumps(payload, sort_keys=True)


def config_hashes(context: ProjectContext) -> dict[str, Any]:
    """Return hashes for all resolved project configuration inputs."""
    return {
        "project": config_files.file_sha256(project_path(context)),
        "environment": {env.reference: env.sha256 for env in context.files},
        "opencode": config_files.file_sha256_str(opencode_json(context)),
        "template": config_files.file_sha256_str(_template_fingerprint(context)),
        "network": config_files.file_sha256_str(_network_fingerprint(context.composed)),
    }


def native_plan(context: ProjectContext) -> tuple[list[str], str]:
    """Run the read-only native environment plan for a project."""
    return SbxEnvironmentGateway(context.runner).plan_environment(
        context.files, context.project.name
    )


def native_rules(context: ProjectContext) -> list[network_domain.NativeRule]:
    """Load native network rules for policy planning."""
    return SbxPolicyGateway(context.runner).list_rules()


def policy_plan(
    context: ProjectContext,
    native: list[network_domain.NativeRule] | None = None,
) -> network_domain.PolicyPlan:
    """Build a policy plan using optional preloaded native rules."""
    rules = native if native is not None else native_rules(context)
    owned = receipt_owned_rule_ids(context.receipt)
    return network_domain.plan_policy(
        sandbox=context.project.name,
        desired=context.composed,
        native_rules=rules,
        owned_rule_ids=owned,
    )


def _template_fingerprint(context: ProjectContext) -> str:
    return json.dumps(
        {
            "packages": context.template.packages,
            "checks": [check.to_dict() for check in context.template.checks],
            "recipes": [recipe.to_dict() for recipe in context.template.recipes],
        },
        sort_keys=True,
    )


def _kits_fingerprint(context: ProjectContext) -> str:
    return json.dumps(environment_domain.declared_kits(context.files), sort_keys=True, default=str)


def _warnings_fingerprint(warnings: list[GuardrailFinding]) -> str:
    return json.dumps(
        [
            {
                "code": finding.code,
                "field": finding.field,
                "message": finding.message,
                "source": finding.source,
            }
            for finding in warnings
        ],
        sort_keys=True,
    )


def _format_warnings(warnings: list[GuardrailFinding]) -> list[str]:
    if not warnings:
        return ["Risk warnings: (none)"]
    return ["Risk warnings:", *[f"  WARN {finding.display()}" for finding in warnings]]


def _format_declared_kits(context: ProjectContext) -> list[str]:
    declarations = environment_domain.declared_kits(context.files)
    if not declarations:
        return ["Declared kits: (none)"]
    lines = ["Declared kits:"]
    for item in declarations:
        rendered = json.dumps(item["entries"], sort_keys=True, default=str)
        lines.append(f"  - {item['environment_file']}: {rendered}")
    return lines


def _workspace_contract(context: ProjectContext) -> dict[str, str]:
    workspace = context.project.workspace
    return {
        "mount": workspace.mount,
        "directory": workspace.directory,
    }


def _format_workspace_contract(context: ProjectContext) -> list[str]:
    workspace = context.project.workspace
    if workspace.mount == "host":
        return [
            f"Workspace mount: host ({workspace.directory})",
            "  WARN host-mounted workspace: the guest agent can modify host project files; "
            "backups skip source and restore is unavailable",
        ]
    return [f"Workspace mount: mountless ({workspace.directory})"]


def receipt_sandbox_id(receipt: Receipt | None) -> str | None:
    """Return the recorded sandbox ID from a typed receipt, if present."""
    if not receipt:
        return None
    sandbox = cast("Mapping[str, object]", receipt.sandbox if "sandbox" in receipt else {})
    value = sandbox.get("id")
    return value if isinstance(value, str) else None


def receipt_owned_rule_ids(receipt: Receipt | None) -> list[str]:
    """Return recorded owned rule IDs from a typed receipt, if present."""
    if not receipt:
        return []
    policy_block = cast("Mapping[str, object]", receipt.policy if "policy" in receipt else {})
    owned = policy_block.get("owned_rule_ids", [])
    if isinstance(owned, (list, tuple)):
        return list(owned)
    return cast("list[str]", owned)


def _receipt_safe(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [_receipt_safe(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _receipt_safe(child) for key, child in value.items()}
    return value


def _receipt_kits(context: ProjectContext) -> list[dict[str, Any]]:
    declarations = environment_domain.declared_kits(context.files)
    return _receipt_safe(declarations)


def _receipt_warnings(warnings: list[GuardrailFinding]) -> list[dict[str, str]]:
    return [
        {
            "code": finding.code,
            "field": finding.field,
            "source": finding.source,
        }
        for finding in warnings
    ]


def _display_local_endpoint(context: ProjectContext) -> str:
    if context.local_endpoint is None:
        return "(not configured)"
    resolution = context.variable_resolutions.get("project.inference.local.endpoint")
    if resolution is not None:
        return resolution.display()
    return context.local_endpoint


def provision_plan(context: ProjectContext) -> plan_model.Plan:
    """Build the reviewed project provisioning plan."""
    _native_argv, native_output = native_plan(context)
    planned_policy = policy_plan(context)
    composed = opencode_json(context)
    project_file = project_path(context)
    existing_sandbox = SbxEnvironmentGateway(context.runner).find_sandbox(context.project.name)
    lines = [
        f"Project: {context.project.name}",
        f"Project file: {project_file} sha256={config_files.file_sha256(project_file)}",
        f"Guardrail mode: {context.mode}",
        *_format_workspace_contract(context),
        *_format_warnings(context.warnings),
        *_format_declared_kits(context),
        f"Template: {context.project.template} (chain: {' -> '.join(context.template.order)})",
        "Native environment files:",
        *[f"  - {env.reference} sha256={env.sha256}" for env in context.files],
        "",
        "Native `sbx env plan` output:",
        native_output or "(no output)",
        "",
        "Guest packages: " + (", ".join(context.template.packages) or "(none)"),
        "Guest checks:",
        *[f"  - {' '.join(check.argv)}" for check in context.template.checks],
        *(
            [
                "Guest recipes:",
                *[
                    f"  - [{recipe.user}] {' '.join(recipe.argv)}"
                    for recipe in context.template.recipes
                ],
            ]
            if context.template.recipes
            else []
        ),
        "",
        format_policy_plan(planned_policy),
        "",
        f"OpenCode files: {', '.join(context.project.opencode.files)}",
        f"OpenCode composed JSON sha256={config_files.file_sha256_str(composed)}",
        f"OpenCode connection strategy: {context.project.opencode.connection}",
        *[
            f"  local provider baseURL: {_display_local_endpoint(context)}",
        ],
        "",
        "Inference:",
        f"  mode: {context.project.inference.mode}",
        "  allow_hosted_data_transfer: "
        f"{str(context.project.inference.allow_hosted_data_transfer).lower()}",
        *(
            [
                f"  local endpoint: {context.local_endpoint}",
                *(
                    [
                        "    template: "
                        f"{context.variable_resolutions['project.inference.local.endpoint'].template}",
                    ]
                    if "project.inference.local.endpoint" in context.variable_resolutions
                    else []
                ),
            ]
            if context.local_endpoint
            else ["  local endpoint: (not configured)"]
        ),
        *(
            [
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
            if (context.composed.resolutions or context.variable_resolutions)
            else []
        ),
        "",
        "Independent composition security assertions:",
        *(f"  ! [{issue.code}] {issue.message}" for issue in context.security_issues),
        *([] if context.security_issues else ["  = composition assertions passed"]),
        "",
        f"Existing sandbox: {'yes' if existing_sandbox else 'no'}",
        f"Receipt: {'present' if context.receipt else 'absent'}",
    ]
    plan = plan_model.Plan.build(
        "Project provisioning plan",
        lines,
        config_files.file_sha256(project_file),
        *(env.sha256 for env in context.files),
        native_output,
        format_policy_plan(planned_policy),
        composed,
        _template_fingerprint(context),
        "".join(f"{issue.code}:{issue.message}" for issue in context.security_issues),
        context.mode,
        _kits_fingerprint(context),
        _warnings_fingerprint(context.warnings),
    )
    logger.info(
        "built provisioning plan: project=%s digest=%s",
        context.project.name,
        plan.digest,
    )
    return plan


def _receipt_hashes(receipt: Receipt | None) -> Mapping[str, object]:
    if not receipt:
        return {}
    hashes = receipt.config_hashes if "config_hashes" in receipt else {}
    return hashes if isinstance(hashes, Mapping) else cast("Mapping[str, object]", hashes)


def _environment_layers_changed(context: ProjectContext) -> bool:
    env_hashes = {env.reference: env.sha256 for env in context.files}
    return _receipt_hashes(context.receipt).get("environment") != env_hashes


def _inference_changed(context: ProjectContext) -> bool:
    recorded = context.receipt.inference if context.receipt else None
    return recorded != context.project.inference.to_dict()


def _connection_changed(context: ProjectContext) -> bool:
    recorded = context.receipt.connection if context.receipt else None
    expected = {
        "strategy": context.project.opencode.connection,
        "host_port": context.project.opencode.host_port,
    }
    return recorded != expected


def _workspace_contract_changed(context: ProjectContext) -> bool:
    if not context.receipt:
        return False
    expected = _workspace_contract(context)
    recorded = context.receipt.workspace
    if recorded is not None:
        return recorded != expected
    return bool(expected["mount"] == "host")


def recreation_reasons(context: ProjectContext) -> list[str]:
    """Return reasons the project requires recreation or migration."""
    reasons: list[str] = []
    if _environment_layers_changed(context):
        reasons.append("native environment layers changed (creation-time options or ports)")
    if not context.receipt:
        reasons.append("no ownership receipt exists for this sandbox")
    if _inference_changed(context):
        reasons.append(
            "inference configuration changed; review policy and recreate if credential "
            "scope changed"
        )
    if _connection_changed(context):
        reasons.append("OpenCode connection strategy or host port changed")
    if _workspace_contract_changed(context):
        reasons.append("workspace mount contract changed (creation-time option)")
    return reasons


def reconcile_plan(context: ProjectContext) -> tuple[plan_model.Plan, list[str]]:
    """Build the reviewed mutable reconciliation plan and reasons."""
    info = SbxEnvironmentGateway(context.runner).inspect_sandbox(context.project.name)
    inspection_warnings = environment_domain.assert_project_identity(
        info,
        context.project,
        expected_id=receipt_sandbox_id(context.receipt),
        mode=context.mode,
    )
    warnings = [*context.warnings, *inspection_warnings]
    planned_policy = policy_plan(context)
    composed = opencode_json(context)
    reasons = recreation_reasons(context)
    lines = [
        f"Reconcile project: {context.project.name} ({info.id})",
        f"Sandbox state: {info.state}",
        f"Guardrail mode: {context.mode}",
        *_format_workspace_contract(context),
        *_format_warnings(warnings),
        *_format_declared_kits(context),
        "",
        *(
            ["Recreation/migration required:", *[f"  ! {reason}" for reason in reasons]]
            if reasons
            else ["No recreation-required difference detected for supported mutable changes."]
        ),
        "",
        format_policy_plan(planned_policy),
        "",
        f"OpenCode composed JSON sha256={config_files.file_sha256_str(composed)}",
        "Guest template packages: " + (", ".join(context.template.packages) or "(none)"),
        "",
        "This command never runs `sbx env rm` followed by create.",
    ]
    plan = plan_model.Plan.build(
        "Project reconciliation plan",
        lines,
        config_files.file_sha256(project_path(context)),
        *(env.sha256 for env in context.files),
        format_policy_plan(planned_policy),
        composed,
        _template_fingerprint(context),
        "".join(reasons),
        context.mode,
        _kits_fingerprint(context),
        _warnings_fingerprint(warnings),
    )
    logger.info(
        "built reconciliation plan: project=%s digest=%s reasons=%d",
        context.project.name,
        plan.digest,
        len(reasons),
    )
    return plan, reasons


def _preflight_baseline(context: ProjectContext) -> None:
    metadata = SbxSettingsGateway(context.runner).load_metadata(
        settings_domain.platform_keys(context.platform)
    )
    security_domain.raise_for_issues(
        security_domain.check_platform_assertions(context.platform, metadata)
    )


def _disk_preflight(context: ProjectContext) -> None:
    usage = shutil.disk_usage(context.state.root)
    free_gib = usage.free / (1024**3)
    if free_gib < MIN_FREE_DISK_GIB:
        raise SecurityBlock(
            f"only {free_gib:.1f} GiB free; at least {MIN_FREE_DISK_GIB} GiB "
            "is required before provisioning"
        )


def _workspace_preflight(context: ProjectContext) -> None:
    workspace = context.project.workspace
    if workspace.mount != "host":
        return
    root = Path(workspace.directory)
    if not root.is_dir():
        raise SecurityBlock(
            f"host-mounted project root does not exist or is not a directory: {root}"
        )
    resolved = root.resolve()
    if resolved != root or resolved in {Path("/"), Path.home().resolve()}:
        raise SecurityBlock(f"host-mounted workspace path is not a safe project root: {root}")


def preflight(context: ProjectContext) -> None:
    """Run security, workspace, host baseline and disk preflight checks."""
    if context.security_issues:
        security_domain.raise_for_issues(context.security_issues)
    _workspace_preflight(context)
    _preflight_baseline(context)
    _disk_preflight(context)


def _init_workspace(context: ProjectContext) -> None:
    project = context.project
    workspace_spec = project.workspace
    if workspace_spec.mount == "host":
        # The host project root is authoritative source; never initialize or
        # clone into it from the guest.
        return
    workspace = workspace_spec.directory
    git = workspace_spec.git
    gateway = SbxGuestGateway(context.runner)
    gateway.run(project.name, ["mkdir", "-p", workspace])
    if git.mode == "init":
        gateway.run(
            project.name,
            ["git", "-C", workspace, "init", "-b", git.branch],
        )
    elif git.mode == "clone":
        if not git.remote:
            raise ConfigError("git clone mode requires workspace.git.remote")
        gateway.run(
            project.name,
            ["git", "clone", "--branch", git.branch, git.remote, workspace],
        )


def deploy_config(context: ProjectContext) -> None:
    """Write and deploy the reviewed OpenCode config to the project guest."""
    path = context.state.path("evidence", f"opencode-{context.project.name}.json")
    write_composed_config(path, context.opencode_config)
    SbxGuestGateway(context.runner).deploy_opencode_config(context.project.name, path)
    logger.info("deployed OpenCode config for project %s", context.project.name)


def write_receipt(
    context: ProjectContext,
    *,
    sandbox_id: str,
    policy_result: network_domain.PolicyApplyResult | None,
    bootstrap: BootstrapResult | None,
    status: str,
    adopted_rule_ids: tuple[str, ...] = (),
    warnings: list[GuardrailFinding] | None = None,
) -> None:
    """Persist project intent, identity, ownership, kits, mode and config hashes."""
    hashes = config_hashes(context)
    accepted_warnings = context.warnings if warnings is None else warnings
    receipt = Receipt(
        schema_version=1,
        project=context.project.name,
        status=status,
        updated_at=context.state.now(),
        security_mode=context.mode,
        workspace=_workspace_contract(context),
        source=project_source(context),
        kits=tuple(_receipt_kits(context)),
        accepted_warnings=tuple(_receipt_warnings(accepted_warnings)),
        config_hashes=hashes,
        sandbox={"name": context.project.name, "id": sandbox_id},
        policy={
            "owned_rule_ids": sorted(
                {
                    *receipt_owned_rule_ids(context.receipt),
                    *(policy_result.added_rule_ids if policy_result else []),
                    *adopted_rule_ids,
                }
            ),
            "revoked_rule_ids": policy_result.revoked_rule_ids if policy_result else [],
        },
        template={
            "name": context.project.template,
            "order": context.template.order,
            "packages": context.template.packages,
            "checks": bootstrap.checks if bootstrap else [],
        },
        opencode={
            "files": list(context.project.opencode.files),
            "connection": context.project.opencode.connection,
        },
        connection={
            "strategy": context.project.opencode.connection,
            "host_port": context.project.opencode.host_port,
        },
        inference=context.project.inference.to_dict(),
        notes=(
            "Native state is authoritative; this receipt records declared intent and "
            "ownership only.",
        ),
    )
    context.state.write_receipt(context.project.name, receipt)
    logger.info(
        "wrote receipt: project=%s status=%s sandbox_id=%s",
        context.project.name,
        status,
        sandbox_id,
    )


def _adopted_rule_ids(
    context: ProjectContext,
    native_after: list[network_domain.NativeRule],
    *,
    only_without_receipt: bool,
) -> list[str]:
    if only_without_receipt and context.receipt is not None:
        return []
    return network_domain.matching_owned_rule_ids(
        native_after, context.composed, context.project.name
    )


def provision(
    context: ProjectContext,
    *,
    native_plan_approved: bool = False,
    resume: bool = False,
) -> ProvisionResult:
    """Create and commission a project after plan approval.

    Runs security, workspace, baseline and disk preflight, takes the
    per-project lock, and (unless resuming) delegates creation to native
    ``sbx env create``. It then inspects the reviewed workspace contract and
    identity, applies scoped policy, bootstraps the guest, initializes Git for
    mountless projects, deploys OpenCode JSON and writes a receipt.

    This function never deletes a failed VM. The caller is responsible for the
    reviewed plan confirmation and for a separate explicit removal decision.

    Args:
        context: Fully loaded project context.
        native_plan_approved: Use native ``--force`` only after the reviewed
            native environment plan has been approved.
        resume: Continue commissioning an existing interrupted create.

    Returns:
        Successful provision result including sandbox ID and policy ownership.

    Raises:
        SecurityBlock: Preflight or effective security verification failed.
        ConflictError: The sandbox exists unexpectedly or policy conflicts.
    """
    preflight(context)
    environment_gateway = SbxEnvironmentGateway(context.runner)
    existing = environment_gateway.find_sandbox(context.project.name)
    if existing is not None and not resume:
        raise ConflictError(
            f"sandbox {context.project.name!r} already exists; use reconciliation, "
            "or `--resume` to finish commissioning an interrupted create"
        )
    if existing is None and resume:
        raise ConflictError(f"cannot resume: sandbox {context.project.name!r} does not exist")
    logger.info("provisioning project %s (resume=%s)", context.project.name, resume)
    with context.state.lock(f"project-{context.project.name}"):
        context.state.journal(
            "provision.start", {"project": context.project.name, "resume": resume}
        )
        try:
            creation_warnings: list[GuardrailFinding] = []
            if not resume:
                creation_warnings = environment_gateway.create_environment(
                    context.files,
                    context.project.name,
                    confirmed=True,
                    native_plan_approved=native_plan_approved,
                    mode=context.mode,
                    workspace=context.project.workspace,
                )
            info = environment_gateway.inspect_sandbox(context.project.name)
            inspection_warnings = environment_domain.assert_project_identity(
                info, context.project, mode=context.mode
            )
            warnings = [*context.warnings, *creation_warnings, *inspection_warnings]
            policy_service = policy_reconciliation.PolicyReconciliationService(
                SbxPolicyGateway(context.runner)
            )
            planned_policy = policy_plan(context)
            if planned_policy.conflicts:
                raise ConflictError("; ".join(planned_policy.conflicts))
            inherited_rule_ids = [rule.id for rule in planned_policy.inherited]
            policy_result = (
                policy_service.apply_policy(planned_policy) if planned_policy.operations else None
            )
            native_after = (
                policy_result.native_rules if policy_result else policy_service.load_native_rules()
            )
            adopted = _adopted_rule_ids(context, native_after, only_without_receipt=True)
            bootstrap = GuestBootstrapService(SbxGuestGateway(context.runner)).bootstrap_guest(
                context.project.name, context.template
            )
            _init_workspace(context)
            deploy_config(context)
            violations = policy_service.verify_policy(context.project.name, context.composed)
            if violations:
                raise SecurityBlock(
                    "effective policy verification failed:\n"
                    + "\n".join(violation.reason for violation in violations)
                )
            write_receipt(
                context,
                sandbox_id=info.id,
                policy_result=policy_result,
                bootstrap=bootstrap,
                status="commissioned",
                adopted_rule_ids=tuple(adopted),
                warnings=warnings,
            )
            context.state.journal(
                "provision.complete", {"project": context.project.name, "sandbox_id": info.id}
            )
            logger.info("provisioned project %s sandbox_id=%s", context.project.name, info.id)
            return ProvisionResult(
                sandbox_id=info.id,
                policy_result=policy_result,
                bootstrap=bootstrap,
                adopted_rule_ids=adopted,
                warnings=warnings,
                inherited_rule_ids=inherited_rule_ids,
            )
        except Exception as exc:
            error_text = redact_text(str(exc))
            context.state.journal(
                "provision.failed",
                {"project": context.project.name, "error": error_text},
            )
            logger.info("provision failed: project=%s error=%s", context.project.name, error_text)
            raise


def reconcile(context: ProjectContext) -> ReconcileResult:
    """Apply supported mutable changes to an existing project.

    Refuses recreation-required changes. Supported mutable work includes scoped
    policy reconciliation, guest package/recipe bootstrap and OpenCode config
    deployment. Effective policy is rechecked and the ownership receipt is
    updated; this function never runs ``sbx env rm`` followed by create.

    Args:
        context: Fully loaded existing project context.

    Returns:
        Reconciliation result with sandbox ID and policy ownership.

    Raises:
        ConflictError: The project requires recreation, has no sandbox, or
            effective policy verification failed.
        SecurityBlock: Preflight or host baseline checks failed.
    """
    preflight(context)
    environment_gateway = SbxEnvironmentGateway(context.runner)
    if environment_gateway.find_sandbox(context.project.name) is None:
        raise ConflictError(f"sandbox {context.project.name!r} does not exist")
    reasons = recreation_reasons(context)
    if reasons:
        raise ConflictError(
            "recreation/migration is required; run a verified backup, restore to a new name, "
            "and remove the old environment only after explicit approval"
        )
    logger.info("reconciling project %s", context.project.name)
    with context.state.lock(f"project-{context.project.name}"):
        info = environment_gateway.inspect_sandbox(context.project.name)
        inspection_warnings = environment_domain.assert_project_identity(
            info,
            context.project,
            expected_id=receipt_sandbox_id(context.receipt),
            mode=context.mode,
        )
        warnings = [*context.warnings, *inspection_warnings]
        policy_service = policy_reconciliation.PolicyReconciliationService(
            SbxPolicyGateway(context.runner)
        )
        planned_policy = policy_plan(context)
        if planned_policy.conflicts:
            raise ConflictError("; ".join(planned_policy.conflicts))
        inherited_rule_ids = [rule.id for rule in planned_policy.inherited]
        policy_result = (
            policy_service.apply_policy(planned_policy) if planned_policy.operations else None
        )
        bootstrap = GuestBootstrapService(SbxGuestGateway(context.runner)).bootstrap_guest(
            context.project.name, context.template
        )
        deploy_config(context)
        violations = policy_service.verify_policy(context.project.name, context.composed)
        if violations:
            raise ConflictError(
                "effective policy verification failed:\n"
                + "\n".join(violation.reason for violation in violations)
            )
        native_after = (
            policy_result.native_rules if policy_result else policy_service.load_native_rules()
        )
        adopted = network_domain.matching_owned_rule_ids(
            native_after, context.composed, context.project.name
        )
        base_receipt = context.receipt if context.receipt is not None else Receipt.from_dict({})
        receipt = base_receipt.with_updates(
            schema_version=1,
            project=context.project.name,
            status="reconciled",
            updated_at=context.state.now(),
            security_mode=context.mode,
            workspace=_workspace_contract(context),
            source=project_source(context),
            kits=tuple(_receipt_kits(context)),
            accepted_warnings=tuple(_receipt_warnings(warnings)),
            config_hashes=config_hashes(context),
            policy={
                "owned_rule_ids": sorted(
                    {
                        *receipt_owned_rule_ids(context.receipt),
                        *(policy_result.added_rule_ids if policy_result else []),
                        *adopted,
                    }
                    - set(policy_result.revoked_rule_ids if policy_result else [])
                )
            },
            template={
                "name": context.project.template,
                "order": context.template.order,
                "packages": context.template.packages,
                "checks": bootstrap.checks,
            },
        )
        context.state.write_receipt(context.project.name, receipt)
        context.state.journal("reconcile.complete", {"project": context.project.name})
        logger.info("reconciled project %s sandbox_id=%s", context.project.name, info.id)
        return ReconcileResult(
            sandbox_id=info.id,
            policy_result=policy_result,
            bootstrap=bootstrap,
            adopted_rule_ids=adopted,
            warnings=warnings,
            inherited_rule_ids=inherited_rule_ids,
        )
