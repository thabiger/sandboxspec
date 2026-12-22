"""Connection guidance and managed OpenCode service orchestration use case.

Safety note: inspection rejects missing sandboxes and reports identity warnings
before host baseline assertions; managed-service apply preserves the legacy
ignored guest return codes and confirmation stays at the command boundary.
"""

from __future__ import annotations

from dataclasses import dataclass

from sandboxspec.domain import security as security_domain
from sandboxspec.domain import settings as settings_domain
from sandboxspec.domain.environment import SandboxInfo, assert_project_identity
from sandboxspec.domain.errors import ConflictError
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.operations import ManagedServiceSelection
from sandboxspec.services.ports import (
    GuestGateway,
    NativeEnvironmentGateway,
    NativeSettingsGateway,
    SshConfigGateway,
    SshConfigSnapshot,
)
from sandboxspec.services.project_context import ProjectContext

STRATEGY_MANAGED = "managed"
STRATEGY_DESKTOP = "desktop"
_SSH_FAILED_ISSUE = "`ssh -G` failed; run `sbx setup ssh` and retry"
_NO_PROXY_ISSUE = "no Docker sandbox ProxyCommand was found in the resolved SSH config"
_STRICT_HOST_KEY_ISSUE = "StrictHostKeyChecking is disabled; restore strict host-key verification"


@dataclass(frozen=True)
class ConnectProjectPorts:
    """Native environment, settings, guest and SSH ports for project connection."""

    environment: NativeEnvironmentGateway
    settings: NativeSettingsGateway
    guest: GuestGateway
    ssh: SshConfigGateway


@dataclass(frozen=True)
class ConnectInspection:
    """Inspected sandbox identity and mode-accepted warnings before planning."""

    name: str
    sandbox: SandboxInfo
    findings: list[GuardrailFinding]

    @property
    def info(self) -> SandboxInfo:
        """Return the inspected sandbox info (alias for ``sandbox``)."""
        return self.sandbox


@dataclass(frozen=True)
class ManagedServicePlan:
    """Reviewed managed OpenCode service setup data and preview commands."""

    sandbox: str
    guest_port: int
    host_port: int
    commands: tuple[tuple[str, ...], ...]

    @property
    def name(self) -> str:
        """Return the sandbox name the managed service is configured on."""
        return self.sandbox

    @property
    def service_commands(self) -> tuple[tuple[str, ...], ...]:
        """Return the reviewed guest service setup commands."""
        return self.commands


@dataclass(frozen=True)
class ConnectPlan:
    """Resolved connection strategy, summary data and optional managed plan."""

    strategy: str
    name: str
    sandbox: SandboxInfo
    workspace_directory: str
    workspace_mount: str
    managed: ManagedServicePlan | None = None

    def require_managed(self) -> ManagedServicePlan:
        """Return managed service data or fail for a desktop connection plan."""
        if self.managed is None:
            raise ConflictError("connection plan does not include a managed service")
        return self.managed


def _managed_service_commands(sandbox: str, guest_port: int) -> tuple[tuple[str, ...], ...]:
    prefix = ("sbx", "exec", "--no-progress", sandbox, "--", "opencode", "service")
    return (
        (*prefix, "set", "hostname", "127.0.0.1"),
        (*prefix, "set", "port", str(guest_port)),
        (*prefix, "set", "remote", "false"),
        (*prefix, "start"),
        (*prefix, "status"),
    )


def ssh_config_issues(snapshot: SshConfigSnapshot) -> list[str]:
    """Derive desktop SSH warnings from one resolved SSH configuration snapshot."""
    if snapshot.returncode != 0:
        return [_SSH_FAILED_ISSUE]
    issues: list[str] = []
    if "proxycommand" not in snapshot.values:
        issues.append(_NO_PROXY_ISSUE)
    if snapshot.values.get("stricthostkeychecking", "").lower() == "no":
        issues.append(_STRICT_HOST_KEY_ISSUE)
    return issues


class ConnectProjectService:
    """Inspect connection state, plan strategy and apply the managed guest service."""

    def __init__(self, ports: ConnectProjectPorts) -> None:
        """Bind the use case to environment, settings, guest and SSH ports."""
        self._ports = ports

    def inspect(self, context: ProjectContext) -> ConnectInspection:
        """Inspect the existing sandbox identity before host baseline checks."""
        name = context.project.name
        if self._ports.environment.find_sandbox(name) is None:
            raise ConflictError(f"sandbox {name!r} does not exist; provision it first")
        sandbox = self._ports.environment.inspect_sandbox(name)
        findings = assert_project_identity(sandbox, context.project, mode=context.mode)
        return ConnectInspection(name=name, sandbox=sandbox, findings=findings)

    def plan(
        self,
        context: ProjectContext,
        inspection: ConnectInspection,
        *,
        managed_service: ManagedServiceSelection,
    ) -> ConnectPlan:
        """Validate host assertions and resolve the project connection strategy.

        Desktop SSH inspection is a separate ``desktop_issues`` call so the
        command can print the strategy line before invoking ``ssh -G``.

        Args:
            context: Loaded project context.
            inspection: Existing sandbox identity inspection.
            managed_service: Explicit selection or project default strategy.

        Returns:
            Connection plan with optional managed service commands.

        Raises:
            SecurityBlock: Platform host assertions failed.
        """
        metadata = self._ports.settings.load_metadata(
            settings_domain.platform_keys(context.platform)
        )
        security_domain.raise_for_issues(
            security_domain.check_platform_assertions(context.platform, metadata)
        )
        name = context.project.name
        workspace = context.project.workspace
        if (
            managed_service is ManagedServiceSelection.SELECTED
            or context.project.opencode.connection == "managed-server"
        ):
            guest_port = context.platform.connection.guest_port
            host_port = (
                context.project.opencode.host_port or context.platform.connection.host_port_range[0]
            )
            managed = ManagedServicePlan(
                sandbox=name,
                guest_port=guest_port,
                host_port=host_port,
                commands=_managed_service_commands(name, guest_port),
            )
            return ConnectPlan(
                strategy=STRATEGY_MANAGED,
                name=name,
                sandbox=inspection.sandbox,
                workspace_directory=workspace.directory,
                workspace_mount=workspace.mount,
                managed=managed,
            )
        return ConnectPlan(
            strategy=STRATEGY_DESKTOP,
            name=name,
            sandbox=inspection.sandbox,
            workspace_directory=workspace.directory,
            workspace_mount=workspace.mount,
        )

    def desktop_issues(
        self,
        context: ProjectContext,
        inspection: ConnectInspection | None = None,
    ) -> list[str]:
        """Inspect the resolved sandbox SSH config and return desktop SSH warnings."""
        name = inspection.name if inspection is not None else context.project.name
        snapshot = self._ports.ssh.inspect(name)
        return ssh_config_issues(snapshot)

    def apply_managed(self, context: ProjectContext, plan: ConnectPlan) -> str:
        """Configure and start the managed guest service and return its status text.

        Args:
            context: Loaded project context.
            plan: Connection plan produced by :meth:`plan`.

        Returns:
            Trimmed native service status output.

        Raises:
            ConflictError: The plan has no managed service or native setup fails.
        """
        managed = plan.require_managed()
        status = self._ports.guest.configure_opencode_service(
            context.project.name, str(managed.guest_port)
        )
        return status.stdout.strip() or status.stderr.strip()
