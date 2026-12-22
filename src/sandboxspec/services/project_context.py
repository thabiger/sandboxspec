"""Typed project context loading and configuration hashing.

Safety note: context loading reads only trusted catalog, environment, OpenCode
and receipt ports; validation errors and provenance conflicts preserve the
existing domain error types and messages.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from sandboxspec.domain import environment as environment_domain
from sandboxspec.domain import network as network_domain
from sandboxspec.domain import security as security_domain
from sandboxspec.domain import values, variables
from sandboxspec.domain.catalog import PlatformSpec, SecretCatalog
from sandboxspec.domain.errors import ConflictError
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import ComposedRules, NativeRule, PolicyPlan
from sandboxspec.domain.project import (
    ProjectSource,
    ProjectSpec,
    Receipt,
    RecreationCheck,
    WorkspaceReceipt,
    normalize_inference_endpoint,
    receipt_owned_rule_ids,
    receipt_workspace,
    resolve_project_source,
)
from sandboxspec.domain.project import recreation_reasons as domain_recreation_reasons
from sandboxspec.domain.security import SecurityIssue
from sandboxspec.domain.templates import TemplateChain, load_template_chain
from sandboxspec.domain.variables import ResolvedValue
from sandboxspec.services import policy_reconciliation
from sandboxspec.services.ports import (
    CommandRunner,
    EnvironmentCompositionLoader,
    FileHasher,
    OpenCodeCompositionRequest,
    OpenCodeStore,
    ProjectCatalog,
    StateRepository,
)

LOCAL_ENDPOINT_WHERE = "project.inference.local.endpoint"


@dataclass
class ProjectContext:
    """Fully loaded trusted context for one project."""

    root: Path
    platform: PlatformSpec
    project: ProjectSpec
    state: StateRepository
    runner: CommandRunner
    files: list[environment_domain.NativeEnvFile]
    template: TemplateChain
    composed: ComposedRules
    secrets_catalog: SecretCatalog
    opencode_config: dict[str, object]
    security_issues: list[SecurityIssue]
    receipt: Receipt | None
    project_root: Path | None = None
    mode: str = "enforced"
    warnings: list[GuardrailFinding] = field(default_factory=list)
    variables: dict[str, str] = field(default_factory=dict)
    variable_resolutions: dict[str, ResolvedValue] = field(default_factory=dict)
    local_endpoint: str | None = None

    @property
    def source(self) -> ProjectSource:
        """Return typed provenance for the project-owned or legacy configuration."""
        return resolve_project_source(self.root, self.project_root)

    @property
    def workspace(self) -> WorkspaceReceipt:
        """Return the typed receipt workspace projection for the current project."""
        return receipt_workspace(self.project.workspace)


@dataclass(frozen=True)
class ProjectContextPorts:
    """Trusted ports required to load one typed project context."""

    catalog: ProjectCatalog
    environment: EnvironmentCompositionLoader
    opencode_store: OpenCodeStore
    state: StateRepository
    runner: CommandRunner


def _resolve_local_inference(
    project: ProjectSpec,
    project_variables: Mapping[str, str],
) -> tuple[ProjectSpec, dict[str, str], dict[str, ResolvedValue], str | None]:
    resolved_variables = dict(project_variables)
    variable_resolutions: dict[str, ResolvedValue] = {}
    local_inference = project.inference.local
    if local_inference is None:
        return project, resolved_variables, variable_resolutions, None
    endpoint_info = variables.resolve_with_info(
        local_inference.endpoint,
        project_variables,
        LOCAL_ENDPOINT_WHERE,
    )
    normalized_endpoint, destination = normalize_inference_endpoint(
        endpoint_info.resolved, LOCAL_ENDPOINT_WHERE
    )
    updated_local = dataclasses.replace(local_inference, endpoint=normalized_endpoint)
    project = dataclasses.replace(
        project,
        inference=dataclasses.replace(project.inference, local=updated_local),
    )
    if endpoint_info.template != endpoint_info.resolved or endpoint_info.names:
        variable_resolutions[LOCAL_ENDPOINT_WHERE] = endpoint_info
    resolved_variables[variables.LOCAL_ENDPOINT_VAR] = normalized_endpoint
    resolved_variables[variables.LOCAL_DESTINATION_VAR] = destination
    return project, resolved_variables, variable_resolutions, normalized_endpoint


def _assert_receipt_source(
    project_name: str,
    receipt: Receipt | None,
    source: ProjectSource,
) -> None:
    recorded = receipt.source if receipt is not None else None
    if isinstance(recorded, Mapping) and recorded.get("project_root") != source.project_root:
        raise ConflictError(
            f"project name {project_name!r} is already recorded for another project root: "
            f"{recorded.get('project_root')}; choose a different project name"
        )


class ProjectContextService:
    """Build a typed project context through catalog, environment and state ports."""

    def __init__(self, *, root: Path, ports: ProjectContextPorts) -> None:
        """Bind the use case to the catalog root and trusted input ports."""
        self._root = root
        self._ports = ports

    def _compose_rules(
        self,
        project: ProjectSpec,
        *,
        project_root: Path | None,
        resolved_variables: Mapping[str, str],
    ) -> ComposedRules:
        return policy_reconciliation.compose_profiles(
            policy_reconciliation.ProfileCompositionRequest(
                profile_names=project.network.profiles,
                project_allow=project.network.allow,
                project_deny=project.network.deny,
                project_root=project_root,
                variables=resolved_variables,
                profiles=self._ports.catalog,
            )
        )

    def load(
        self,
        project_name: str | None,
        *,
        project_root: Path | None = None,
    ) -> ProjectContext:
        """Load all trusted project inputs and the current receipt.

        Args:
            project_name: Legacy catalog project name, or None for project-owned
                configuration under ``project_root``.
            project_root: Resolved project-owned configuration root, if any.

        Returns:
            Fully typed project context with resolved variables and receipt.

        Raises:
            ConflictError: The project name is already recorded for another root.
        """
        catalog = self._ports.catalog
        platform = catalog.platform()
        project = catalog.project(project_name, project_root=project_root)
        mode = project.security.mode
        files = list(self._ports.environment.load_composition(project, project_root=project_root))
        warnings = [finding for env in files for finding in env.warnings]
        template = load_template_chain(catalog, project.template, project_root=project_root)
        project_variables = environment_domain.collect_variables(files)
        project, resolved_variables, variable_resolutions, local_endpoint = (
            _resolve_local_inference(project, project_variables)
        )
        composed = self._compose_rules(
            project,
            project_root=project_root,
            resolved_variables=resolved_variables,
        )
        secrets_catalog = catalog.secrets_catalog()
        opencode_config = self._ports.opencode_store.compose_config(
            OpenCodeCompositionRequest(
                files=project.opencode.files,
                local_endpoint=local_endpoint,
                inference_mode=project.inference.mode,
                project_root=project_root,
                variables=resolved_variables,
            )
        )
        issues = security_domain.check_composition_security(
            project, composed, secrets_catalog=secrets_catalog
        )
        receipt = self._ports.state.read_receipt(project.name)
        source = resolve_project_source(self._root, project_root)
        _assert_receipt_source(project.name, receipt, source)
        return ProjectContext(
            root=self._root,
            platform=platform,
            project=project,
            state=self._ports.state,
            runner=self._ports.runner,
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


def project_source(context: ProjectContext) -> dict[str, str]:
    """Return provenance for the project-owned or legacy configuration."""
    return context.source.to_dict()


def project_path(context: ProjectContext) -> Path:
    """Return the legacy or project-owned composition file path."""
    if context.project_root is not None:
        return values.workspace_manifest_path(context.project_root)
    return context.root / "projects" / f"{context.project.name}.yaml"


def opencode_json(context: ProjectContext) -> str:
    """Return the canonical serialized composed OpenCode config."""
    return json.dumps(context.opencode_config, indent=2, sort_keys=True)


def network_fingerprint(composed: ComposedRules) -> str:
    """Return the deterministic JSON fingerprint for composed network rules."""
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


def template_fingerprint(context: ProjectContext) -> str:
    """Return the deterministic JSON fingerprint for the resolved template chain."""
    return json.dumps(
        {
            "packages": context.template.packages,
            "checks": [check.to_dict() for check in context.template.checks],
            "recipes": [recipe.to_dict() for recipe in context.template.recipes],
        },
        sort_keys=True,
    )


def kits_fingerprint(context: ProjectContext) -> str:
    """Return the deterministic JSON fingerprint for declared native kits."""
    return json.dumps(
        environment_domain.declared_kits(context.files),
        sort_keys=True,
        default=str,
    )


def warnings_fingerprint(warnings: Sequence[GuardrailFinding]) -> str:
    """Return the deterministic JSON fingerprint for accepted warnings."""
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


def config_hashes(
    context: ProjectContext,
    hasher: FileHasher,
) -> dict[str, object]:
    """Return hashes for all resolved project configuration inputs."""
    return {
        "project": hasher.file_sha256(project_path(context)),
        "environment": {env.reference: env.sha256 for env in context.files},
        "opencode": hasher.file_sha256_str(opencode_json(context)),
        "template": hasher.file_sha256_str(template_fingerprint(context)),
        "network": hasher.file_sha256_str(network_fingerprint(context.composed)),
    }


def policy_plan(context: ProjectContext, native: Sequence[NativeRule]) -> PolicyPlan:
    """Build a policy plan from preloaded native rules."""
    return network_domain.plan_policy(
        sandbox=context.project.name,
        desired=context.composed,
        native_rules=native,
        owned_rule_ids=receipt_owned_rule_ids(context.receipt),
    )


def recreation_reasons(context: ProjectContext) -> list[str]:
    """Return reasons the project requires recreation or migration."""
    return domain_recreation_reasons(
        RecreationCheck(
            environment_hashes={env.reference: env.sha256 for env in context.files},
            receipt=context.receipt,
            inference=context.project.inference,
            opencode=context.project.opencode,
            workspace=context.project.workspace,
        )
    )
