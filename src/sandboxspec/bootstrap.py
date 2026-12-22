"""Composition root: snapshot settings once and build core runtime dependencies.

Safety note: the runner is built from one immutable environment snapshot so
cloud variables and PATH cannot change mid-invocation.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from pathlib import Path

from sandboxspec import config
from sandboxspec.adapters.archive_store import ArchiveStore
from sandboxspec.adapters.capability_probe import CapabilityProbe
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.adapters.config_files import ConfigFileHasher
from sandboxspec.adapters.disk_space import FilesystemDiskSpace
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.opencode_store import OpenCodeStore
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.adapters.sbx_secrets import SbxSecretGateway
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.adapters.ssh_config import SshConfigAdapter
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.adapters.workspace_files import WorkspaceFiles
from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.errors import AppError
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.security import SecurityIssue, check_platform_assertions
from sandboxspec.domain.settings import SettingMeta
from sandboxspec.services.backup_project import BackupProjectPorts, BackupProjectService
from sandboxspec.services.connect_project import (
    ConnectProjectPorts,
    ConnectProjectService,
)
from sandboxspec.services.discover_capabilities import DiscoverCapabilitiesService
from sandboxspec.services.host_baseline import HostBaselineService
from sandboxspec.services.manage_user_config import (
    ManageUserConfigPorts,
    ManageUserConfigService,
)
from sandboxspec.services.ports import (
    Clock,
    CommandRunner,
    HostBaselineIssue,
    HostPolicyIssueProvider,
    SettingAssertionProvider,
    StateRepository,
)
from sandboxspec.services.project_commissioning import ProjectCommissioningPorts
from sandboxspec.services.project_context import (
    ProjectContext,
    ProjectContextPorts,
    ProjectContextService,
)
from sandboxspec.services.provision_project import ProvisionProjectService
from sandboxspec.services.reconcile_project import ReconcileProjectService
from sandboxspec.services.remove_project import (
    RemoveProjectPorts,
    RemoveProjectService,
)
from sandboxspec.services.restore_project import (
    RestoreProjectPorts,
    RestoreProjectService,
)
from sandboxspec.services.scaffold_project import (
    ScaffoldProjectPorts,
    ScaffoldProjectService,
)
from sandboxspec.services.verify_project import VerificationPorts, VerifyProjectService

logger = logging.getLogger(__name__)


def load_settings(environ: Mapping[str, str] | None = None) -> config.AppSettings:
    """Read one immutable settings snapshot from an injected mapping or process env.

    Args:
        environ: Optional environment mapping; defaults to reading
            ``os.environ`` exactly once.

    Returns:
        A frozen :class:`config.AppSettings` snapshot preserving legacy defaults.
    """
    return config.load_settings(environ)


@contextmanager
def settings_scope(
    settings: config.AppSettings | None = None,
) -> Generator[config.AppSettings, None, None]:
    """Bind one settings snapshot for a CLI invocation.

    Nested scopes reuse the active snapshot so command helpers and direct
    command entry points cannot observe mid-invocation environment changes.

    Args:
        settings: Optional explicit snapshot; otherwise the active snapshot is
            reused or the current environment is read once.

    Yields:
        The settings snapshot bound to the current execution context.
    """
    with config.settings_scope(settings) as resolved:
        yield resolved


def current_settings() -> config.AppSettings:
    """Return the active settings snapshot, or read the environment for direct calls."""
    return config.current_settings()


def build_runner(settings: config.AppSettings | None = None) -> Runner:
    """Create a trusted native runner from explicit settings.

    Args:
        settings: Snapshot holding PATH, the full base environment and the
            default command timeout; defaults to the active snapshot for direct
            helper calls.

    Returns:
        A runner whose child processes only see the snapshotted environment.
    """
    resolved = settings if settings is not None else config.current_settings()
    return Runner(
        path_env=resolved.path_env,
        env=resolved.base_env,
        timeout=resolved.command_timeout,
    )


def build_state(
    settings: config.AppSettings | None = None,
    root: str | Path | None = None,
    *,
    repo_root: str | Path | None = None,
) -> StateStore:
    """Create the runtime state store from explicit settings.

    Args:
        settings: Snapshot holding the catalog and state roots; defaults to the
            active snapshot for direct helper calls.
        root: Optional explicit state root override.
        repo_root: Optional catalog/repository root used to refuse state inside
            the repository.

    Returns:
        A private state store bound to this snapshot.
    """
    resolved = settings if settings is not None else config.current_settings()
    resolved_repo = Path(repo_root) if repo_root is not None else config.catalog_root(resolved)
    return StateStore(root, repo_root=resolved_repo, settings=resolved)


def load_project_context(
    project_name: str | None,
    *,
    root: Path,
    state: StateRepository,
    runner: CommandRunner,
    project_root: Path | None = None,
) -> ProjectContext:
    """Load trusted project inputs and the current receipt from explicit ports.

    Safety note: the project context is composed from the catalog repository,
    native environment loader, OpenCode store, state and runner injected here.

    Args:
        project_name: Legacy catalog project name or project-owned manifest name.
        root: Catalog/repository root holding trusted platform and project files.
        state: Private state repository used to load the current receipt.
        runner: Trusted argv command runner for native inspection and loading.
        project_root: Optional project-owned workspace root.

    Returns:
        The fully loaded typed project context.
    """
    repository = CatalogRepository(root, settings=config.current_settings())
    service = ProjectContextService(
        root=Path(root),
        ports=ProjectContextPorts(
            catalog=repository,
            environment=SbxEnvironmentGateway(runner, catalog=repository),
            opencode_store=OpenCodeStore(repository),
            state=state,
            runner=runner,
        ),
    )
    context = service.load(project_name, project_root=project_root)
    logger.info(
        "loaded project context: project=%s mode=%s root=%s receipt=%s",
        context.project.name,
        context.mode,
        context.source.project_root,
        "present" if context.receipt else "absent",
    )
    return context


class _PlatformCatalogAdapter:
    """Platform catalog port combining the catalog repository and file hashing."""

    def __init__(self, repository: CatalogRepository) -> None:
        """Bind the port to one catalog repository."""
        self._repository = repository

    def platform(self) -> PlatformSpec:
        """Load and validate the effective platform baseline specification."""
        return self._repository.platform()

    def platform_config_path(self) -> Path:
        """Return the effective platform configuration file path."""
        return self._repository.platform_config_path()

    def file_sha256(self, path: str | Path) -> str:
        """Return the SHA-256 digest of one trusted configuration file."""
        return config.file_sha256(path)


def _host_policy_issues(runner: Runner) -> list[HostBaselineIssue]:
    try:
        rules = SbxPolicyGateway(runner).list_rules()
    except AppError as exc:
        logger.warning(
            "could not inspect native policy for host baseline: error=%s",
            redact_text(str(exc)),
        )
        issues: list[HostBaselineIssue] = []
        issues.append(SecurityIssue("S04", f"could not inspect native policy: {exc}"))
        return issues
    for rule in rules:
        if (
            rule.decision == "deny"
            and rule.scope == "global"
            and rule.applies_to in {"all", "global"}
            and rule.resource_type == "network"
        ):
            return []
    issues: list[HostBaselineIssue] = []
    issues.append(
        SecurityIssue(
            "S04",
            "no active global network deny fallback was observed; inspect `sbx policy ls --wide`",
        )
    )
    return issues


class _HostPolicyIssueProvider:
    """Host policy issue provider bound to one native runner."""

    def __init__(self, runner: Runner) -> None:
        """Bind the provider to a trusted native command runner."""
        self._runner = runner

    def __call__(self) -> list[HostBaselineIssue]:
        """Return host-global native network policy fallback issues."""
        return _host_policy_issues(self._runner)


def _setting_assertion_issues(
    platform: PlatformSpec,
    metadata: Mapping[str, SettingMeta],
) -> list[HostBaselineIssue]:
    issues: list[HostBaselineIssue] = []
    issues.extend(check_platform_assertions(platform, metadata))
    return issues


def build_host_baseline_service(
    settings: config.AppSettings | None = None,
    *,
    runner: Runner | None = None,
) -> HostBaselineService:
    """Build the host baseline use case from one settings snapshot.

    Args:
        settings: Optional settings snapshot; defaults to the active snapshot
            so a CLI invocation observes one environment snapshot.
        runner: Optional trusted native runner override for commands or tests
            that keep legacy runner injection; defaults to a runner built from
            the resolved snapshot.

    Returns:
        A service wired to platform catalog, settings, state, security and
        policy ports.
    """
    resolved = settings if settings is not None else config.current_settings()
    repo_root = resolved.catalog_root()
    repository = CatalogRepository(repo_root, settings=resolved)
    catalog = _PlatformCatalogAdapter(repository)
    native_runner = runner if runner is not None else build_runner(resolved)
    state = build_state(resolved, repo_root=repo_root)
    gateway = SbxSettingsGateway(native_runner)
    security_issues: SettingAssertionProvider = _setting_assertion_issues
    policy_issues: HostPolicyIssueProvider = _HostPolicyIssueProvider(native_runner)
    return HostBaselineService(
        catalog=catalog,
        settings_gateway=gateway,
        state=state,
        security_issues=security_issues,
        policy_issues=policy_issues,
    )


def build_project_commissioning_ports(context: ProjectContext) -> ProjectCommissioningPorts:
    """Build native, file and disk ports for a loaded project context."""
    runner = context.runner
    return ProjectCommissioningPorts(
        environment=SbxEnvironmentGateway(runner),
        settings=SbxSettingsGateway(runner),
        policy=SbxPolicyGateway(runner),
        guest=SbxGuestGateway(runner),
        opencode=OpenCodeStore(),
        hasher=ConfigFileHasher(),
        disk=FilesystemDiskSpace(),
    )


def build_backup_project_ports(context: ProjectContext) -> BackupProjectPorts:
    """Build native, guest, archive, catalog, hashing and state ports for backups."""
    runner = context.runner
    return BackupProjectPorts(
        environment=SbxEnvironmentGateway(runner),
        guest=SbxGuestGateway(runner),
        runner=runner,
        archive=ArchiveStore(),
        state=context.state,
        resolver=CatalogRepository(context.root, settings=config.current_settings()),
        hasher=ConfigFileHasher(),
    )


def build_backup_project_service(
    context: ProjectContext,
    *,
    ports: BackupProjectPorts | None = None,
) -> BackupProjectService:
    """Build the project backup use case from one loaded project context."""
    resolved = ports if ports is not None else build_backup_project_ports(context)
    return BackupProjectService(resolved)


def build_provision_project_service(
    context: ProjectContext,
    *,
    ports: ProjectCommissioningPorts | None = None,
) -> ProvisionProjectService:
    """Build the project provisioning use case from one loaded project context."""
    resolved = ports if ports is not None else build_project_commissioning_ports(context)
    return ProvisionProjectService(resolved)


def build_reconcile_project_service(
    context: ProjectContext,
    *,
    ports: ProjectCommissioningPorts | None = None,
) -> ReconcileProjectService:
    """Build the project reconciliation use case from one loaded project context."""
    resolved = ports if ports is not None else build_project_commissioning_ports(context)
    return ReconcileProjectService(resolved)


def build_verification_ports(context: ProjectContext) -> VerificationPorts:
    """Build native, secret-metadata, hashing and state ports for verification."""
    runner = context.runner
    return VerificationPorts(
        environment=SbxEnvironmentGateway(runner),
        settings=SbxSettingsGateway(runner),
        policy=SbxPolicyGateway(runner),
        guest=SbxGuestGateway(runner),
        secrets=SbxSecretGateway(runner),
        hasher=ConfigFileHasher(),
        state=context.state,
    )


def build_verify_project_service(
    context: ProjectContext,
    *,
    ports: VerificationPorts | None = None,
) -> VerifyProjectService:
    """Build the read-only project verification use case from a loaded project context."""
    resolved = ports if ports is not None else build_verification_ports(context)
    return VerifyProjectService(resolved)


def build_connect_project_ports(context: ProjectContext) -> ConnectProjectPorts:
    """Build native environment, settings, guest and SSH ports for connection."""
    runner = context.runner
    return ConnectProjectPorts(
        environment=SbxEnvironmentGateway(runner),
        settings=SbxSettingsGateway(runner),
        guest=SbxGuestGateway(runner),
        ssh=SshConfigAdapter(runner),
    )


def build_connect_project_service(
    context: ProjectContext,
    *,
    ports: ConnectProjectPorts | None = None,
) -> ConnectProjectService:
    """Build the project connection use case from one loaded project context."""
    resolved = ports if ports is not None else build_connect_project_ports(context)
    return ConnectProjectService(resolved)


def build_remove_project_ports(context: ProjectContext) -> RemoveProjectPorts:
    """Build native environment, archive and hashing ports for project removal."""
    return RemoveProjectPorts(
        environment=SbxEnvironmentGateway(context.runner),
        archive=ArchiveStore(),
        hasher=ConfigFileHasher(),
    )


def build_remove_project_service(
    context: ProjectContext,
    *,
    ports: RemoveProjectPorts | None = None,
) -> RemoveProjectService:
    """Build the backup-gated removal use case from one loaded project context."""
    resolved = ports if ports is not None else build_remove_project_ports(context)
    return RemoveProjectService(resolved)


def build_restore_project_service(
    *,
    platform: PlatformSpec,
    state: StateRepository,
    runner_factory: Callable[[], CommandRunner] | None = None,
) -> RestoreProjectService:
    """Build the project restore use case from one platform/state snapshot."""
    resolved_factory = runner_factory if runner_factory is not None else build_runner
    return RestoreProjectService(
        RestoreProjectPorts(
            platform=platform,
            state=state,
            archive=ArchiveStore(),
            load_context=load_project_context,
            runner_factory=resolved_factory,
            commissioning_ports_for=build_project_commissioning_ports,
        )
    )


def build_workspace_files() -> WorkspaceFiles:
    """Create the workspace file adapter for project paths and scaffold I/O."""
    return WorkspaceFiles()


def build_capability_probe(runner: CommandRunner) -> CapabilityProbe:
    """Create the allowlisted read-only capability probe adapter."""
    return CapabilityProbe(runner)


def build_discover_capabilities_service(
    *,
    runner: CommandRunner,
    state: StateRepository | None = None,
    clock: Clock | None = None,
) -> DiscoverCapabilitiesService:
    """Build the read-only capability discovery use case."""
    resolved_clock = clock
    if resolved_clock is None and state is None:
        resolved_clock = config.current_settings().clock
    return DiscoverCapabilitiesService(
        build_capability_probe(runner),
        state=state,
        clock=resolved_clock,
    )


def build_manage_user_config_ports(
    catalog_root: str | Path | None = None,
) -> ManageUserConfigPorts:
    """Build workspace file, catalog and user-config root ports."""
    settings = config.current_settings()
    return ManageUserConfigPorts(
        files=build_workspace_files(),
        catalog_root=Path(catalog_root) if catalog_root is not None else None,
        user_config_root=settings.user_config_root(),
    )


def build_manage_user_config_service(
    catalog_root: str | Path | None = None,
) -> ManageUserConfigService:
    """Build the user-config locate/seed use case from explicit or active settings."""
    return ManageUserConfigService(build_manage_user_config_ports(catalog_root))


def build_scaffold_project_service(
    catalog_root: str | Path | None = None,
) -> ScaffoldProjectService:
    """Build the project scaffold use case from explicit or active settings."""
    settings = config.current_settings()
    root = Path(catalog_root) if catalog_root is not None else settings.catalog_root()
    repository = CatalogRepository(root, settings=settings)
    return ScaffoldProjectService(
        ScaffoldProjectPorts(catalog=repository, files=build_workspace_files()),
        catalog_root=root,
    )
