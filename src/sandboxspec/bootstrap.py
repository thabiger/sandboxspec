"""Composition root: snapshot settings once and build core runtime dependencies.

Safety note: the runner is built from one immutable environment snapshot so
cloud variables and PATH cannot change mid-invocation.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

from sandboxspec import config
from sandboxspec.adapters.archive_store import ArchiveStore
from sandboxspec.adapters.capability_probe import CapabilityProbe
from sandboxspec.adapters.catalog_repository import (
    CatalogRepository,
    WorkspaceLocation,
    discover_workspace_project,
)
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
from sandboxspec.domain import values
from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.errors import AppError, Cancelled, ConfigError
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.security import SecurityIssue, check_platform_assertions
from sandboxspec.domain.settings import SettingMeta
from sandboxspec.services.backup_project import BackupProjectPorts, BackupProjectService
from sandboxspec.services.connect_project import (
    ConnectProjectPorts,
    ConnectProjectService,
)
from sandboxspec.services.discover_capabilities import DiscoverCapabilitiesService
from sandboxspec.services.host_baseline import HostBaselinePorts, HostBaselineService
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
from sandboxspec.services.receipts import ReceiptService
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

AppSettings = config.AppSettings

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProjectTarget:
    """Resolved project name and catalog/project configuration roots."""

    name: str
    catalog_root: Path
    project_root: Path | None = None


class App:
    """Per-invocation composition context bound to one settings snapshot.

    Adapters, state stores and catalog repositories are constructed lazily so
    help, argument errors and unknown commands never validate catalog or state
    configuration, then cached so every command in the invocation shares them.
    """

    def __init__(
        self,
        settings: config.AppSettings,
        *,
        runner_factory: Callable[[], CommandRunner] | None = None,
        catalog_root_factory: Callable[[], Path] | None = None,
    ) -> None:
        """Bind the invocation to one immutable settings snapshot and adapters."""
        self.settings = settings
        self._runner_override = runner_factory
        self._catalog_root_override = catalog_root_factory
        self._runner_cache: CommandRunner | None = None
        self._state_cache: StateStore | None = None
        self._repository_cache: CatalogRepository | None = None
        self._catalog_root_cache: Path | None = None

    def catalog_root(self) -> Path:
        """Return the effective catalog root, honoring the CLI override."""
        if self._catalog_root_override is not None:
            return Path(self._catalog_root_override())
        if self._catalog_root_cache is None:
            self._catalog_root_cache = config.catalog_root(self.settings)
        return self._catalog_root_cache

    @property
    def runner(self) -> CommandRunner:
        """Return the invocation's trusted native runner."""
        if self._runner_cache is None:
            if self._runner_override is not None:
                self._runner_cache = self._runner_override()
            else:
                self._runner_cache = build_runner(self.settings)
        return self._runner_cache

    @property
    def runner_factory(self) -> Callable[[], CommandRunner]:
        """Return a factory that reuses the invocation's trusted runner."""
        return lambda: self.runner

    def repository(self) -> CatalogRepository:
        """Return the cached catalog repository bound to this snapshot."""
        if self._repository_cache is None:
            self._repository_cache = CatalogRepository(self.catalog_root(), settings=self.settings)
        return self._repository_cache

    def build_state(self, root: str | Path | None = None) -> StateStore:
        """Return the cached state store, refusing state inside the repository."""
        if root is None and self._state_cache is not None:
            return self._state_cache
        state = StateStore(root, repo_root=self.catalog_root(), settings=self.settings)
        if root is None:
            self._state_cache = state
        return state

    def load_platform(self) -> PlatformSpec:
        """Load the trusted platform configuration for this invocation."""
        return self.repository().platform()

    def discover_workspace_project(
        self, start_dir: str | Path | None = None
    ) -> WorkspaceLocation | None:
        """Return the nearest project-owned workspace location, if any."""
        start = Path.cwd() if start_dir is None else Path(start_dir)
        return discover_workspace_project(start)

    def project_from_environment(self, settings: config.AppSettings | None = None) -> str | None:
        """Return the trimmed PROJECT value from this snapshot or an override."""
        return project_from_environment(settings if settings is not None else self.settings)

    def backup_from_environment(self, settings: config.AppSettings | None = None) -> str | None:
        """Return the trimmed BACKUP value from this snapshot or an override."""
        return backup_from_environment(settings if settings is not None else self.settings)

    def resolve_project_target(
        self,
        project_name: str | None = None,
        *,
        start_dir: str | Path | None = None,
    ) -> ProjectTarget:
        """Resolve a legacy project name or project-owned workspace target."""
        return resolve_project_target(
            project_name,
            start_dir=start_dir,
            catalog_root=self.catalog_root(),
            settings=self.settings,
        )

    def project_context(
        self,
        project_name: str | None = None,
        *,
        start_dir: str | Path | None = None,
    ) -> ProjectContext:
        """Load a project context through the invocation's state and runner."""
        target = self.resolve_project_target(project_name, start_dir=start_dir)
        with config.use_settings(self.settings):
            return load_project_context(
                target.name,
                root=target.catalog_root,
                state=self.build_state(),
                runner=self.runner,
                project_root=target.project_root,
            )


_ACTIVE_APP: ContextVar[App | None] = ContextVar("sandboxspec_app", default=None)


def build_app(
    settings: config.AppSettings | None = None,
    *,
    runner_factory: Callable[[], CommandRunner] | None = None,
    catalog_root_factory: Callable[[], Path] | None = None,
) -> App:
    """Create one composition context for a CLI invocation or direct command call.

    Args:
        settings: Optional immutable settings snapshot; defaults to the active
            snapshot or one fresh environment read.
        runner_factory: Optional trusted runner factory override for tests or
            compatibility hooks.
        catalog_root_factory: Optional catalog-root provider override for tests
            or compatibility hooks.

    Returns:
        A lazy per-invocation composition context.
    """
    resolved = settings if settings is not None else config.current_settings()
    return App(
        resolved,
        runner_factory=runner_factory,
        catalog_root_factory=catalog_root_factory,
    )


def active_app() -> App | None:
    """Return the composition context bound to the current execution context."""
    return _ACTIVE_APP.get()


@contextmanager
def use_app(app: App) -> Generator[App, None, None]:
    """Bind one composition context for the current execution context."""
    token = _ACTIVE_APP.set(app)
    try:
        yield app
    finally:
        _ACTIVE_APP.reset(token)


def current_app() -> App:
    """Return the bound composition context, or build one from active settings."""
    app = _ACTIVE_APP.get()
    if app is not None:
        return app
    return build_app()


def catalog_root(settings: config.AppSettings | None = None) -> Path:
    """Return the validated catalog root for explicit or active settings."""
    return config.catalog_root(settings)


def project_from_environment(settings: config.AppSettings | None = None) -> str | None:
    """Return the PROJECT value from explicit settings or the active snapshot."""
    resolved = settings if settings is not None else config.current_settings()
    value = (resolved.project or "").strip()
    return value or None


def backup_from_environment(settings: config.AppSettings | None = None) -> str | None:
    """Return the BACKUP value from explicit settings or the active snapshot."""
    resolved = settings if settings is not None else config.current_settings()
    value = (resolved.backup or "").strip()
    return value or None


def _workspace_project_name(
    catalog: Path,
    location: WorkspaceLocation,
    settings: config.AppSettings,
) -> str:
    repository = CatalogRepository(catalog, settings=settings)
    return repository.project(None, project_root=location.project_root).name


def _resolve_explicit_target(
    catalog: Path,
    explicit: str | None,
    workspace_name: str | None,
) -> ProjectTarget:
    if not explicit:
        raise Cancelled(
            "PROJECT is required or run inside a project containing .sandbox/sandbox.yaml"
        )
    legacy_path = catalog / "projects" / f"{explicit}.yaml"
    if legacy_path.is_file():
        return ProjectTarget(values.validate_project_name(explicit), catalog, None)
    if workspace_name is not None:
        raise ConfigError(
            f"project {explicit!r} not found; the workspace manifest declares {workspace_name!r}"
        )
    raise ConfigError(
        f"project composition not found: projects/{explicit}.yaml or .sandbox/sandbox.yaml"
    )


def _match_workspace_target(
    catalog: Path,
    explicit: str | None,
    location: WorkspaceLocation | None,
    settings: config.AppSettings,
) -> tuple[ProjectTarget | None, str | None]:
    if location is None:
        return None, None
    workspace_name = _workspace_project_name(catalog, location, settings)
    if explicit is None or explicit == workspace_name:
        return ProjectTarget(workspace_name, catalog, location.project_root), workspace_name
    return None, workspace_name


def resolve_project_target(
    project_name: str | None = None,
    *,
    start_dir: str | Path | None = None,
    catalog_root: str | Path | None = None,
    settings: config.AppSettings | None = None,
) -> ProjectTarget:
    """Resolve a legacy named project or a project-owned ``.sandbox`` workspace."""
    resolved = settings if settings is not None else config.current_settings()
    catalog = (
        Path(catalog_root).resolve()
        if catalog_root is not None
        else config.catalog_root(resolved).resolve()
    )
    explicit = project_name if project_name is not None else project_from_environment(resolved)
    start = start_dir if start_dir is not None else Path.cwd()
    location = discover_workspace_project(start)
    workspace_target, workspace_name = _match_workspace_target(
        catalog, explicit, location, resolved
    )
    if workspace_target is not None:
        return workspace_target
    return _resolve_explicit_target(catalog, explicit, workspace_name)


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


def _host_policy_issues(runner: CommandRunner) -> list[HostBaselineIssue]:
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

    def __init__(self, runner: CommandRunner) -> None:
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
    runner: CommandRunner | None = None,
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
        HostBaselinePorts(
            catalog=catalog,
            settings_gateway=gateway,
            state=state,
            security_issues=security_issues,
            policy_issues=policy_issues,
        )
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


def build_backup_project_ports(
    context: ProjectContext,
    *,
    settings: config.AppSettings | None = None,
) -> BackupProjectPorts:
    """Build native, guest, archive, catalog, hashing and state ports for backups."""
    runner = context.runner
    resolved = settings if settings is not None else config.current_settings()
    return BackupProjectPorts(
        environment=SbxEnvironmentGateway(runner),
        guest=SbxGuestGateway(runner),
        runner=runner,
        archive=ArchiveStore(),
        state=context.state,
        resolver=CatalogRepository(context.root, settings=resolved),
        hasher=ConfigFileHasher(),
    )


def build_backup_project_service(
    context: ProjectContext,
    *,
    ports: BackupProjectPorts | None = None,
    settings: config.AppSettings | None = None,
) -> BackupProjectService:
    """Build the project backup use case from one loaded project context."""
    resolved = (
        ports if ports is not None else build_backup_project_ports(context, settings=settings)
    )
    return BackupProjectService(resolved)


def build_receipt_service(context: ProjectContext) -> ReceiptService:
    """Build a receipt service bound to the context state and file hasher."""
    return ReceiptService(context.state, ConfigFileHasher())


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
    settings: config.AppSettings | None = None,
) -> DiscoverCapabilitiesService:
    """Build the read-only capability discovery use case."""
    resolved_clock = clock
    if resolved_clock is None and state is None:
        resolved = settings if settings is not None else config.current_settings()
        resolved_clock = resolved.clock
    return DiscoverCapabilitiesService(
        build_capability_probe(runner),
        state=state,
        clock=resolved_clock,
    )


def build_manage_user_config_ports(
    catalog_root: str | Path | None = None,
    *,
    settings: config.AppSettings | None = None,
) -> ManageUserConfigPorts:
    """Build workspace file, catalog and user-config root ports."""
    resolved = settings if settings is not None else config.current_settings()
    return ManageUserConfigPorts(
        files=build_workspace_files(),
        catalog_root=Path(catalog_root) if catalog_root is not None else None,
        user_config_root=resolved.user_config_root(),
    )


def build_manage_user_config_service(
    catalog_root: str | Path | None = None,
    *,
    settings: config.AppSettings | None = None,
) -> ManageUserConfigService:
    """Build the user-config locate/seed use case from explicit or active settings."""
    return ManageUserConfigService(build_manage_user_config_ports(catalog_root, settings=settings))


def build_scaffold_project_service(
    catalog_root: str | Path | None = None,
    *,
    settings: config.AppSettings | None = None,
) -> ScaffoldProjectService:
    """Build the project scaffold use case from explicit or active settings."""
    resolved = settings if settings is not None else config.current_settings()
    root = Path(catalog_root) if catalog_root is not None else resolved.catalog_root()
    repository = CatalogRepository(root, settings=resolved)
    return ScaffoldProjectService(
        ScaffoldProjectPorts(catalog=repository, files=build_workspace_files()),
        catalog_root=root,
    )
