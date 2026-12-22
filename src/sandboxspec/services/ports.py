"""Ports (Protocols) and clock alias used by state and service adapters.

The protocols are expressed in domain language and stay free of I/O libraries,
configuration imports and adapter implementations. Adapters satisfy them
structurally.
"""

from __future__ import annotations

import builtins
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol, override, runtime_checkable

from sandboxspec.domain.catalog import (
    CatalogEntry,
    PlatformSpec,
    ProfileSpec,
    SecretCatalog,
    TemplateSpec,
)
from sandboxspec.domain.environment import GuardrailFinding, NativeEnvFile, SandboxInfo
from sandboxspec.domain.network import NativeRule, PolicyCheck, PolicyOperation
from sandboxspec.domain.operations import (
    CommandOptions,
    Confirmation,
    LockWaitMode,
    NativePlanApproval,
    ReferenceExistence,
)
from sandboxspec.domain.project import (
    BackupIndexEntry,
    ProjectSpec,
    Receipt,
    WorkspaceContract,
)
from sandboxspec.domain.settings import SettingChange, SettingMeta
from sandboxspec.domain.templates import (
    BootstrapPlan,
    BootstrapResult,
    GuestCommandResult,
    GuestInfo,
    TemplateCatalog,
)

Clock = Callable[[], datetime]


@dataclass(frozen=True)
class EnvironmentCreateRequest:
    """Reviewed inputs for creating one native sandbox environment.

    Args:
        files: Reviewed native environment layers in order.
        name: Stable project sandbox name.
        confirmation: Explicit operator confirmation at the boundary.
        native_plan: Approval state for passing native ``--force``.
        mode: Project guardrail mode (enforced or warn).
        workspace: Normalized workspace contract, or None for mountless legacy.
    """

    files: Sequence[NativeEnvFile]
    name: str
    confirmation: Confirmation
    native_plan: NativePlanApproval = NativePlanApproval.UNAPPROVED
    mode: str = "enforced"
    workspace: WorkspaceContract | None = None


@dataclass(frozen=True)
class EnvironmentRemoveRequest:
    """Reviewed inputs for stopping and removing one native sandbox environment.

    Args:
        files: Reviewed native environment layers in order.
        name: Stable project sandbox name.
        confirmation: Explicit operator confirmation at the boundary.
    """

    files: Sequence[NativeEnvFile]
    name: str
    confirmation: Confirmation


@dataclass(frozen=True)
class OpenCodeCompositionRequest:
    """Inputs for composing ordered native OpenCode JSON files.

    Args:
        files: Ordered native OpenCode JSON references.
        inference_mode: Project inference composition mode.
        local_endpoint: Optional normalized local endpoint override.
        project_root: Optional project-owned configuration root.
        variables: Optional strict ``${NAME}`` template variables.
    """

    files: Sequence[str]
    inference_mode: str
    local_endpoint: str | None = None
    project_root: str | Path | None = None
    variables: Mapping[str, str] | None = None


@dataclass(frozen=True)
class ScaffoldFileWriteRequest:
    """Reviewed scaffold documents to create exclusively under a project root.

    Args:
        config_dir: Project-owned configuration directory.
        manifest_path: Project-owned sandbox manifest path.
        environment_path: Project-owned native environment layer path.
        environment_data: Validated environment layer document.
        manifest_data: Validated project composition manifest document.
    """

    config_dir: str | Path
    manifest_path: str | Path
    environment_path: str | Path
    environment_data: Mapping[str, object]
    manifest_data: Mapping[str, object]


@runtime_checkable
class WorkspaceFilesGateway(Protocol):
    """Project path resolution, detection glob matching and scaffold file writes."""

    def resolve_project_root(self, directory: str | Path) -> Path:
        """Resolve a project directory argument to an absolute path."""

    def is_directory(self, path: str | Path) -> bool:
        """Return whether a path is an existing directory."""

    def is_file(self, path: str | Path) -> bool:
        """Return whether a path is an existing regular file."""

    def is_unsafe_host_workspace_root(self, root: str | Path) -> bool:
        """Return whether a host workspace root mounts filesystem root or home."""

    def path_exists(self, path: str | Path) -> bool:
        """Return whether a filesystem path exists."""

    def workspace_config_dir(self, project_root: str | Path) -> Path:
        """Return the project-owned sandbox configuration directory."""

    def workspace_manifest_path(self, project_root: str | Path) -> Path:
        """Return the project-owned workspace manifest path."""

    def match_patterns(self, project_root: str | Path, patterns: Sequence[str]) -> tuple[str, ...]:
        """Return detection patterns matched by files under the project root."""

    def write_scaffold_files(
        self,
        request: ScaffoldFileWriteRequest,
    ) -> builtins.list[Path]:
        """Write reviewed scaffold documents exclusively and return created paths.

        Args:
            request: Validated configuration directory, target paths and documents.

        Returns:
            Created environment and manifest paths in creation order.

        Raises:
            FileExistsError: Any target path already exists.
            OSError: The directory or a target file cannot be written.
        """

    def remove_created(self, paths: Sequence[str | Path]) -> None:
        """Remove previously created scaffold files in reverse order."""

    def copy_config_file(self, source: str | Path, target: str | Path) -> None:
        """Copy a shipped configuration file to a private target path.

        Raises:
            ConfigError: The shipped source file is missing.
        """


@runtime_checkable
class ScaffoldCatalog(Protocol):
    """Catalog lookup, reference resolution and project validation for scaffolding."""

    def list_named(
        self, kind: str, project_root: str | Path | None = None
    ) -> builtins.list[CatalogEntry]:
        """List effective named templates or profiles with layer provenance."""

    def template(self, reference: str, project_root: str | Path | None = None) -> TemplateSpec:
        """Load and validate a template by name for an optional project root."""

    def profile(self, reference: str, project_root: str | Path | None = None) -> ProfileSpec:
        """Load and validate a profile by name for an optional project root."""

    def resolve_named_config(
        self,
        kind: str,
        name: str,
        *,
        project_root: str | Path | None = None,
    ) -> Path:
        """Resolve a named template or profile from catalog or project config."""

    def catalog_reference_exists(
        self,
        relative: str,
        *,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> bool:
        """Return whether a catalog-relative reference exists in catalog layers."""

    def project(
        self, name: str | None = None, project_root: str | Path | None = None
    ) -> ProjectSpec:
        """Load and validate a legacy or project-owned project composition."""


@runtime_checkable
class CommandResultView(Protocol):
    """Read-only command result fields required by native adapters."""

    @property
    def argv(self) -> tuple[str, ...]:
        """Return the executed argv vector."""

    @property
    def returncode(self) -> int:
        """Return the native process exit status."""

    @property
    def stdout(self) -> str:
        """Return captured standard output."""

    @property
    def stderr(self) -> str:
        """Return captured standard error."""

    @property
    def duration_seconds(self) -> float:
        """Return the elapsed command duration in seconds."""


class _CommandRunnerBase(Protocol):
    """Base argv runner contract shared by the runtime command runner port."""

    def run(
        self,
        argv: Sequence[str],
        *,
        options: CommandOptions | None = None,
    ) -> CommandResultView:
        """Execute a trusted argv vector without a shell and return the result.

        Args:
            argv: Command and literal arguments validated by the runner.
            options: Optional timeout, failure mode, cwd, env additions and input.

        Returns:
            Captured command result with redactable output.

        Raises:
            CapabilityError: The executable is missing, invalid or not runnable.
            SecurityBlock: Cloud execution was requested via argv or env.
            RuntimeFailure: The command timed out or failed in raise mode.
        """


@runtime_checkable
class CommandRunner(_CommandRunnerBase, Protocol):
    """Argv-only native command runner port used by services and adapters."""

    @override
    def run(
        self,
        argv: Sequence[str],
        *,
        options: CommandOptions | None = None,
    ) -> CommandResultView:
        """Execute a trusted argv vector without a shell and return the result.

        The runner resolves the executable from the trusted PATH, rejects cloud
        execution via argv and environment, and captures text output. Defaults
        match the legacy contract: runner timeout, raise on non-zero exit,
        inherited cwd and environment, no standard input.

        Args:
            argv: Command and literal arguments.
            options: Optional timeout, failure mode, cwd, env additions and input.

        Returns:
            Captured command result.

        Raises:
            CapabilityError: The executable is missing, invalid or not runnable.
            SecurityBlock: Cloud execution was requested via argv or env.
            RuntimeFailure: The command timed out or failed in raise mode.
        """

    def run_interactive(
        self,
        argv: Sequence[str],
        *,
        cwd: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> int:
        """Run an interactive native approval command and return its exit code."""


@runtime_checkable
class CapabilityProbeGateway(Protocol):
    """Allowlisted read-only native capability probe port."""

    def run(self, argv: Sequence[str]) -> CommandResultView:
        """Execute one allowlisted probe argv vector and return its result."""


NativeRunner = CommandRunner


@dataclass(frozen=True)
class SshConfigSnapshot:
    """Parsed result of resolving one sandbox SSH configuration with ``ssh -G``."""

    # Native `ssh -G` exit status; nonzero records a failed inspection.
    returncode: int
    # Resolved lowercase first-wins SSH option values.
    values: Mapping[str, str]


@runtime_checkable
class SshConfigGateway(Protocol):
    """Read-only ``ssh -G`` resolved-configuration inspection gateway."""

    def inspect(self, sandbox_name: str) -> SshConfigSnapshot:
        """Resolve one sandbox SSH configuration and return parsed option values."""


@runtime_checkable
class FileHasher(Protocol):
    """Digest helper for trusted project configuration inputs."""

    def file_sha256(self, path: str | Path) -> str:
        """Return the SHA-256 digest of a trusted file."""

    def file_sha256_str(self, text: str) -> str:
        """Return the SHA-256 digest of a UTF-8 text value."""


ProjectFileHasher = FileHasher


@runtime_checkable
class DiskSpaceProbe(Protocol):
    """Free-space probe used by project preflight checks."""

    def free_gib(self, path: str | Path) -> float:
        """Return available filesystem space in gibibytes for a path."""


@runtime_checkable
class EnvironmentCompositionLoader(Protocol):
    """Load ordered native environment layers for a project."""

    def load_composition(
        self,
        project: ProjectSpec,
        *,
        project_root: str | Path | None = None,
    ) -> builtins.list[NativeEnvFile]:
        """Load ordered project environment layers."""


@runtime_checkable
class HostBaselineIssue(Protocol):
    """One host baseline assertion or native policy issue."""

    @property
    def code(self) -> str:
        """Return the stable issue code (for example ``S03``)."""

    @property
    def message(self) -> str:
        """Return the human-readable issue message."""


@runtime_checkable
class HostPlatformCatalog(Protocol):
    """Platform baseline specification and configuration file digest access."""

    def platform(self) -> PlatformSpec:
        """Load and validate the effective platform baseline specification."""

    def platform_config_path(self) -> Path:
        """Return the effective platform configuration file path."""

    def file_sha256(self, path: str | Path) -> str:
        """Return the SHA-256 digest of one trusted configuration file."""


@runtime_checkable
class SettingAssertionProvider(Protocol):
    """Provider of independent host setting assertion issues."""

    def __call__(
        self, platform: PlatformSpec, metadata: Mapping[str, SettingMeta]
    ) -> Sequence[HostBaselineIssue]:
        """Return setting assertion issues for the collected native metadata."""


@runtime_checkable
class HostPolicyIssueProvider(Protocol):
    """Provider of host-global native policy fallback issues."""

    def __call__(self) -> Sequence[HostBaselineIssue]:
        """Return native policy issues for the current host state."""


@runtime_checkable
class StateSettings(Protocol):
    """Minimal settings view needed to construct a state repository."""

    @property
    def clock(self) -> Clock:
        """Return the injected timezone-aware UTC clock."""

    def state_root(self) -> Path:
        """Return the default runtime state root."""


Settings = StateSettings


@runtime_checkable
class SecretMetadataGateway(Protocol):
    """Read-only native custom secret metadata command gateway."""

    def read_secret_metadata(self) -> CommandResultView:
        """Run the native read-only custom secret listing and return its result."""


@runtime_checkable
class NativeSettingsGateway(Protocol):
    """Native setting metadata and set/unset command execution gateway."""

    def load_metadata(self, extra_keys: Sequence[str] = ()) -> dict[str, SettingMeta]:
        """Load installed metadata, querying declared hidden keys per key."""

    def get_metadata(self, key: str) -> SettingMeta:
        """Load metadata for one native setting key."""

    def execute(self, change: SettingChange) -> None:
        """Execute one reviewed native setting set or unset command."""


@runtime_checkable
class ProfileCatalog(Protocol):
    """Profile lookup used to compose network policy rules."""

    def profile(self, reference: str, project_root: str | Path | None = None) -> ProfileSpec:
        """Load and validate a network profile by name or reference."""


@runtime_checkable
class ProjectCatalog(ProfileCatalog, TemplateCatalog, Protocol):
    """Platform, project, profile, template and secret catalog lookup port."""

    def platform(self) -> PlatformSpec:
        """Load and validate the effective platform baseline specification."""

    def project(
        self,
        name: str | None = None,
        project_root: str | Path | None = None,
    ) -> ProjectSpec:
        """Load and validate a legacy or project-owned project composition."""

    def secrets_catalog(self) -> SecretCatalog:
        """Load and validate typed secret catalog metadata without values."""


@runtime_checkable
class CatalogReferenceResolver(Protocol):
    """Resolve catalog or project-local file references without path escapes."""

    def resolve_reference(
        self,
        reference: str,
        *,
        project_root: str | Path | None = None,
        existence: ReferenceExistence = ReferenceExistence.REQUIRED,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> Path:
        """Resolve a reference to a checked path without escaping its root.

        Args:
            reference: Catalog-prefixed, project-local or repository-relative path.
            project_root: Optional project-owned configuration root.
            existence: Whether a resolved regular file must already exist.
            allowed_suffixes: Optional allowed resolved path suffixes.

        Returns:
            Resolved path contained in the applicable configuration root.

        Raises:
            ConfigError: The path is invalid, escapes its root, has a rejected
                suffix or is missing when existence is ``REQUIRED``.
        """


@runtime_checkable
class OpenCodeStore(Protocol):
    """Read, compose, validate and privately write OpenCode JSON files."""

    def compose_config(self, request: OpenCodeCompositionRequest) -> dict[str, object]:
        """Compose and validate native OpenCode JSON files.

        Reads each referenced JSON document in order, merges it and applies
        reviewed inference and strict template variable resolution before
        returning the validated composed document.

        Args:
            request: Ordered file references, inference mode, endpoint, root and
                optional strict variables.

        Returns:
            Composed OpenCode configuration document.

        Raises:
            CapabilityError: A reference cannot be resolved or parsed as JSON.
            ConfigError: Composition or inference validation failed.
            SecurityBlock: Credential-shaped text was found in a source file.
        """

    def write_composed_config(self, path: str | Path, composed: Mapping[str, object]) -> Path:
        """Write a private composed OpenCode JSON file."""


@runtime_checkable
class _EnvironmentCreator(Protocol):
    """Shared creation contract for the native environment gateway ports."""

    def create_environment(
        self,
        request: EnvironmentCreateRequest,
    ) -> builtins.list[GuardrailFinding]:
        """Create a reviewed native environment and assert the workspace contract.

        Refuses an existing same-name sandbox, passes native ``--force`` only
        with ``NativePlanApproval.APPROVED``, and inspects the created sandbox
        for the reviewed workspace contract and guardrail findings.

        Args:
            request: Reviewed files, name, confirmation, native plan approval,
                guardrail mode and optional workspace contract.

        Returns:
            Inspection warnings accepted in ``warn`` mode.

        Raises:
            SecurityBlock: Confirmation is missing or workspace/guardrail
                assertions fail in enforced mode.
            ConflictError: The name already exists or native creation failed.
        """


@runtime_checkable
class NativeEnvironmentGateway(_EnvironmentCreator, Protocol):
    """Native environment listing, inspection, lifecycle and file loading gateway."""

    def list_sandboxes(self) -> builtins.list[dict[str, object]]:
        """List native sandboxes as parsed JSON records."""

    def find_sandbox(self, name: str) -> dict[str, object] | None:
        """Return a named native sandbox record, or None."""

    def inspect_sandbox(self, name: str) -> SandboxInfo:
        """Inspect a native sandbox and parse its security-relevant fields."""

    def plan_environment(
        self, files: Sequence[NativeEnvFile], name: str
    ) -> tuple[builtins.list[str], str]:
        """Build the native environment plan command and return redacted output."""

    @override
    def create_environment(
        self,
        request: EnvironmentCreateRequest,
    ) -> builtins.list[GuardrailFinding]:
        """Create a reviewed native environment and assert the workspace contract.

        Refuses an existing same-name sandbox, passes native ``--force`` only
        with ``NativePlanApproval.APPROVED``, and inspects the created sandbox
        for the reviewed workspace contract and guardrail findings.

        Args:
            request: Reviewed files, name, confirmation, native plan approval,
                guardrail mode and optional workspace contract.

        Returns:
            Inspection warnings accepted in ``warn`` mode.

        Raises:
            SecurityBlock: Confirmation is missing or workspace/guardrail
                assertions fail in enforced mode.
            ConflictError: The name already exists or native creation failed.
        """

    def remove_environment(self, request: EnvironmentRemoveRequest) -> None:
        """Stop and remove a native environment with explicit confirmation.

        Stops the sandbox best-effort, runs the native interactive removal and
        confirms the sandbox is gone before returning.

        Args:
            request: Reviewed files, name and confirmation at the boundary.

        Raises:
            SecurityBlock: Confirmation is missing.
            ConflictError: Native removal failed or the sandbox remains present.
        """

    def load_native_env(
        self,
        reference: str,
        *,
        mode: str = "enforced",
        project_root: str | Path | None = None,
        host_root: str | Path | None = None,
    ) -> NativeEnvFile:
        """Load and validate one native environment layer."""

    def load_composition(
        self, project: ProjectSpec, *, project_root: str | Path | None = None
    ) -> builtins.list[NativeEnvFile]:
        """Load ordered project environment layers."""


@runtime_checkable
class GuestGateway(Protocol):
    """Native guest probing, command execution, OpenCode, session and archive gateway."""

    def probe(self, sandbox: str) -> GuestInfo:
        """Probe guest identity, OS, architecture and common tools."""

    def argv(self, sandbox: str, argv: Sequence[str], *, user: str = "agent") -> list[str]:
        """Build a native argv vector for executing a guest command."""

    def run(self, sandbox: str, argv: Sequence[str], *, user: str = "agent") -> GuestCommandResult:
        """Run one argv command in the guest as the requested user."""

    def run_bootstrap(self, sandbox: str, plan: BootstrapPlan) -> BootstrapResult:
        """Execute reviewed bootstrap commands and guest checks."""

    def deploy_opencode_config(self, sandbox: str, composed_path: str | Path) -> GuestCommandResult:
        """Merge, deploy and ownership-normalize guest OpenCode JSON."""

    def read_opencode_config(self, sandbox: str) -> GuestCommandResult:
        """Read the guest agent OpenCode JSON config."""

    def list_sessions(self, sandbox: str, directory: str) -> list[str]:
        """List native OpenCode session IDs for a workspace."""

    def export_sessions(self, sandbox: str, directory: str, destination: str | Path) -> list[str]:
        """Export native OpenCode sessions into a private directory."""

    def import_sessions(self, sandbox: str, session_dir: str | Path) -> None:
        """Import exported OpenCode session files into the guest."""

    def archive_workspace(
        self,
        sandbox: str,
        workspace: str,
        archive_path: str,
        excludes: Sequence[str],
    ) -> None:
        """Create a guest workspace tar archive with reviewed exclusions."""

    def extract_archive(
        self,
        sandbox: str,
        workspace: str,
        archive: str | Path,
        guest_archive: str,
    ) -> None:
        """Copy a validated host archive into the guest and extract it."""

    def git_state(self, sandbox: str, workspace: str) -> dict[str, object]:
        """Read guest Git branch, head and dirty state."""

    def configure_opencode_service(self, sandbox: str, port: str) -> GuestCommandResult:
        """Configure and start the guest OpenCode managed service on loopback."""


@runtime_checkable
class NativePolicyGateway(Protocol):
    """Native network policy listing, execution and decision check gateway."""

    def list_rules(self) -> builtins.list[NativeRule]:
        """Load parsed native network policy rules."""

    def execute(self, operation: PolicyOperation) -> None:
        """Execute one reviewed native policy add or revoke operation."""

    def check(self, sandbox: str, target: str, *, protocol: str = "tcp") -> PolicyCheck:
        """Evaluate one target against effective native policy decisions."""


@runtime_checkable
class ReceiptRepository(Protocol):
    """Receipt path, read and write operations for one project."""

    def receipt_path(self, project: str) -> Path:
        """Return the validated receipt path for a project."""

    def write_receipt(self, project: str, receipt: Receipt | Mapping[str, object]) -> Path:
        """Atomically persist a project receipt."""

    def read_receipt(self, project: str) -> Receipt | None:
        """Read and parse a project receipt, or return None."""


@runtime_checkable
class EvidenceStore(Protocol):
    """Private read-only evidence writes."""

    def evidence_path(self, name: str) -> Path:
        """Return the validated evidence path for a name."""

    def write_evidence(self, name: str, value: object) -> Path:
        """Atomically write JSON evidence and return its path."""


@runtime_checkable
class Journal(Protocol):
    """Append-only operation audit journal."""

    def journal(self, event: str, details: Mapping[str, object]) -> None:
        """Append one operation event with structured details."""


@runtime_checkable
class Lock(Protocol):
    """Exclusive advisory lock acquisition for state operations."""

    def lock(
        self,
        name: str,
        *,
        wait_mode: LockWaitMode = LockWaitMode.BLOCKING,
    ) -> AbstractContextManager[None]:
        """Hold a named exclusive lock for the context duration.

        Args:
            name: Validated lowercase lock name.
            wait_mode: Block until available or fail immediately when held.

        Raises:
            ConfigError: The lock name is invalid.
            RuntimeFailure: A nonblocking lock is already held.
        """


@runtime_checkable
class StateRepository(ReceiptRepository, EvidenceStore, Journal, Lock, Protocol):
    """Cohesive private state repository: receipts, evidence, journal and locks."""

    @property
    def root(self) -> Path:
        """Return the resolved private state root."""

    @property
    def clock(self) -> Clock:
        """Return the injected UTC clock."""

    def now(self) -> str:
        """Return the current UTC timestamp in legacy ISO-8601 form."""

    def path(self, *parts: str) -> Path:
        """Build a validated path beneath the private state root."""


@runtime_checkable
class BackupIndexRepository(Protocol):
    """Persistent backup index operations over typed index entries."""

    @property
    def path(self) -> Path:
        """Return the backup index JSON path."""

    def list(self) -> builtins.list[BackupIndexEntry]:
        """Return all backup index entries in stored order."""

    def load(self) -> builtins.list[BackupIndexEntry]:
        """Load all backup index entries (legacy alias for ``list``)."""

    def add(self, entry: BackupIndexEntry | Mapping[str, object]) -> None:
        """Add or replace one backup index entry."""

    def prune(self, *, retention_count: int) -> builtins.list[str]:
        """Remove older complete entries while keeping the newest count."""

    def find(self, backup_id: str) -> BackupIndexEntry | None:
        """Return the first entry matching a backup ID, or None."""

    def latest(self, project: str) -> BackupIndexEntry | None:
        """Return the newest complete entry for a project, or None."""


@runtime_checkable
class BackupArchiveGateway(DiskSpaceProbe, Protocol):
    """Backup archive validation, hashing, staging, manifest and index gateway."""

    def validate_archive(self, path: str | Path, *, max_uncompressed_gib: int) -> Sequence[object]:
        """Validate an archive for traversal, links, special files, duplicates and size."""

    def sha256(self, path: str | Path) -> str:
        """Return the SHA-256 digest of a file path."""

    def file_size(self, path: str | Path) -> int:
        """Return the byte size of a file path."""

    def path_exists(self, path: str | Path) -> bool:
        """Return whether a filesystem path exists."""

    def directory_exists(self, path: str | Path) -> bool:
        """Return whether a filesystem path is an existing directory."""

    def create_staging(self, staging: Path) -> None:
        """Create a private backup staging directory."""

    def write_manifest(self, staging: Path, manifest: Mapping[str, object]) -> None:
        """Atomically write a manifest JSON file into staging."""

    def publish_staging(self, staging: Path, final: Path) -> None:
        """Move a completed staging directory into its final backup directory."""

    def discard_staging(self, staging: Path) -> None:
        """Remove a staging directory after a failed backup."""

    def load_manifest(self, backup_dir: str | Path) -> dict[str, object]:
        """Load and schema-check a backup manifest."""

    def validate_backup(
        self, backup_dir: str | Path, *, max_uncompressed_gib: int
    ) -> dict[str, object]:
        """Validate a backup manifest, archive checksum and archive members."""

    def latest_backup_for_project(
        self, state: StateRepository, project: str
    ) -> BackupIndexEntry | None:
        """Return the newest complete backup index entry for a project."""

    def find_backup_entry(self, state: StateRepository, backup_id: str) -> BackupIndexEntry | None:
        """Return the first backup index entry matching a backup ID, or None."""

    def record_backup_index(self, state: StateRepository, entry: BackupIndexEntry) -> None:
        """Record a completed backup entry in the private backup index."""
