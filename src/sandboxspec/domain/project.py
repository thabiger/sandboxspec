"""Frozen project manifest specs, workspace contracts and manifest invariants.

Constructors re-validate structural invariants with the existing configuration
error messages. File loading, path containment and URL parsing happen at the
adapter boundary; models use the stdlib URL parser directly for validation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from sandboxspec.domain import values, variables
from sandboxspec.domain.catalog import ProfileRuleSpec
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.guardrails import validate_mode

_BRANCH_RE = re.compile(r"[A-Za-z0-9._/-]+")


def _require_component(value: object, expected: type[object], where: str) -> None:
    if not isinstance(value, expected):
        raise ConfigError(f"{where} must be a mapping")


def _validate_branch(value: object) -> str:
    branch = values._str(value, "project.workspace.git.branch")
    if not _BRANCH_RE.fullmatch(branch) or ".." in branch:
        raise ConfigError("project.workspace.git.branch is not a safe branch name")
    return branch


def _validate_remote(value: object) -> str | None:
    if value is None:
        return None
    remote = values._str(value, "project.workspace.git.remote")
    parsed = urlparse(remote)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ConfigError("project.workspace.git.remote must be an HTTPS URL")
    if parsed.username or parsed.password:
        raise ConfigError("project.workspace.git.remote must not embed credentials")
    return remote


def _validate_git_mode(mode: object, choices: set[str]) -> str:
    return values._enum(mode, "project.workspace.git.mode", choices)


@dataclass(frozen=True)
class WorkspaceGitSpec:
    """Validated Git bootstrap contract for a project workspace."""

    mode: str = "empty"
    branch: str = "main"
    remote: str | None = None

    def __post_init__(self) -> None:
        mode = _validate_git_mode(self.mode, {"init", "clone", "empty", "existing"})
        branch = _validate_branch(self.branch)
        remote = _validate_remote(self.remote)
        object.__setattr__(self, "mode", mode)
        object.__setattr__(self, "branch", branch)
        object.__setattr__(self, "remote", remote)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy workspace git mapping."""
        return {"mode": self.mode, "branch": self.branch, "remote": self.remote}


@dataclass(frozen=True)
class WorkspaceContract:
    """Validated mountless or host-mounted workspace contract."""

    mount: str
    directory: str
    git: WorkspaceGitSpec = field(default_factory=WorkspaceGitSpec)

    def __post_init__(self) -> None:
        mount = values._enum(self.mount, "project.workspace.mount", {"none", "host"})
        if not isinstance(self.git, WorkspaceGitSpec):
            raise ConfigError("project.workspace.git must be a mapping")
        if mount == "host":
            directory = values._str(self.directory, "project.workspace.directory")
            path = Path(directory)
            if not path.is_absolute():
                raise ConfigError(
                    f"project.workspace.directory must be an absolute host path: {directory!r}"
                )
            if path.resolve() in {Path("/"), Path.home().resolve()}:
                raise ConfigError(
                    "project.workspace.mount: host may not mount the filesystem root or "
                    "home directory"
                )
            _validate_git_mode(self.git.mode, {"existing"})
        else:
            directory = values.validate_guest_path(self.directory, "project.workspace.directory")
            if not directory.startswith("/home/agent/"):
                raise ConfigError("project.workspace.directory must be beneath /home/agent")
            _validate_git_mode(self.git.mode, {"init", "clone", "empty"})
        object.__setattr__(self, "mount", mount)
        object.__setattr__(self, "directory", directory)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy workspace contract mapping."""
        return {
            "mount": self.mount,
            "directory": self.directory,
            "git": self.git.to_dict(),
        }


def _validate_environment_files(files: tuple[str, ...]) -> tuple[str, ...]:
    if not files:
        raise ConfigError("project.environment.files may not be empty")
    normalized: list[str] = []
    for index, reference in enumerate(files):
        ref = values._str(reference, f"project.environment.files[{index}]")
        if not ref.endswith(".sbxenv.yaml"):
            raise ConfigError(f"native environment files must end with .sbxenv.yaml: {ref}")
        normalized.append(ref)
    if len(set(normalized)) != len(normalized):
        raise ConfigError("project.environment.files contains duplicates")
    return tuple(normalized)


@dataclass(frozen=True)
class EnvironmentSpec:
    """Ordered native environment layer references for a project."""

    files: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "files", _validate_environment_files(self.files))

    def to_dict(self) -> dict[str, object]:
        """Return the legacy environment files mapping."""
        return {"files": list(self.files)}


def _validate_project_profiles(profiles: tuple[str, ...]) -> tuple[str, ...]:
    normalized: list[str] = []
    for index, item in enumerate(profiles):
        value = values._str(item, f"project.network.profiles[{index}]")
        if not values.PROFILE_NAME_RE.fullmatch(value):
            raise ConfigError(f"invalid profile name: {value!r}")
        normalized.append(value)
    if len(set(normalized)) != len(normalized):
        raise ConfigError("project network profiles contain duplicates")
    return tuple(normalized)


def _validate_project_rules(
    rules: tuple[ProfileRuleSpec, ...], decision: str
) -> tuple[ProfileRuleSpec, ...]:
    for rule in rules:
        if not isinstance(rule, ProfileRuleSpec):
            raise ConfigError(f"project.network.{decision} must contain validated network rules")
        if rule.decision != decision:
            raise ConfigError(
                f"project.network.{decision} contains a rule with a different decision"
            )
    return tuple(rules)


@dataclass(frozen=True)
class NetworkSpec:
    """Validated project network profiles and additional allow/deny rules."""

    profiles: tuple[str, ...] = ()
    allow: tuple[ProfileRuleSpec, ...] = ()
    deny: tuple[ProfileRuleSpec, ...] = ()

    def __post_init__(self) -> None:
        profiles = _validate_project_profiles(self.profiles)
        allow = _validate_project_rules(self.allow, "allow")
        deny = _validate_project_rules(self.deny, "deny")
        object.__setattr__(self, "profiles", profiles)
        object.__setattr__(self, "allow", allow)
        object.__setattr__(self, "deny", deny)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy project network mapping."""
        return {
            "profiles": list(self.profiles),
            "allow": [rule.to_dict() for rule in self.allow],
            "deny": [rule.to_dict() for rule in self.deny],
        }


def _validate_opencode_files(files: tuple[str, ...]) -> tuple[str, ...]:
    if not files:
        raise ConfigError("project.opencode.files may not be empty")
    normalized = [
        values._str(reference, f"project.opencode.files[{index}]")
        for index, reference in enumerate(files)
    ]
    return tuple(normalized)


@dataclass(frozen=True)
class OpencodeSpec:
    """Validated OpenCode fragment references and connection strategy."""

    files: tuple[str, ...]
    connection: str
    host_port: int | None = None

    def __post_init__(self) -> None:
        files = _validate_opencode_files(self.files)
        connection = values._enum(
            self.connection,
            "project.opencode.connection",
            {"managed-server", "desktop-ssh"},
        )
        host_port = (
            None
            if self.host_port is None
            else values.validate_host_port(self.host_port, "project.opencode.host_port")
        )
        object.__setattr__(self, "files", files)
        object.__setattr__(self, "connection", connection)
        object.__setattr__(self, "host_port", host_port)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy OpenCode configuration mapping."""
        return {
            "files": list(self.files),
            "connection": self.connection,
            "host_port": self.host_port,
        }


@dataclass(frozen=True)
class LocalInferenceSpec:
    """Validated local inference endpoint and optional model identifier."""

    endpoint: str
    model_id: str | None = None

    def __post_init__(self) -> None:
        endpoint = values._str(self.endpoint, "project.inference.local.endpoint")
        variables.validate_template(endpoint, "project.inference.local.endpoint")
        if "${" not in endpoint:
            values.normalize_inference_endpoint(
                endpoint,
                "project.inference.local.endpoint",
                parse_url=urlparse,
            )
        model_id = (
            None
            if self.model_id is None
            else values._str(self.model_id, "project.inference.local.model_id")
        )
        object.__setattr__(self, "endpoint", endpoint)
        object.__setattr__(self, "model_id", model_id)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy local inference mapping."""
        return {"endpoint": self.endpoint, "model_id": self.model_id}


@dataclass(frozen=True)
class InferenceSpec:
    """Validated inference mode, hosted-transfer consent and local endpoint."""

    mode: str
    allow_hosted_data_transfer: bool = False
    local: LocalInferenceSpec | None = None

    def __post_init__(self) -> None:
        mode = values._enum(
            self.mode,
            "project.inference.mode",
            {"local-only", "hosted", "hosted-go"},
        )
        allow_hosted = values._bool(
            self.allow_hosted_data_transfer,
            "project.inference.allow_hosted_data_transfer",
        )
        validate_inference_consent(mode, allow_hosted=allow_hosted)
        if self.local is not None and not isinstance(self.local, LocalInferenceSpec):
            raise ConfigError("project.inference.local must be a mapping")
        if mode == "local-only" and self.local is None:
            raise ConfigError(
                "project.inference.local.endpoint is required for local-only inference"
            )
        object.__setattr__(self, "mode", mode)
        object.__setattr__(self, "allow_hosted_data_transfer", allow_hosted)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy project inference mapping."""
        return {
            "mode": self.mode,
            "allow_hosted_data_transfer": self.allow_hosted_data_transfer,
            "local": None if self.local is None else self.local.to_dict(),
        }


def validate_inference_consent(mode: str, *, allow_hosted: bool) -> None:
    """Reject inference modes whose hosted-transfer consent is inconsistent."""
    if mode == "local-only" and allow_hosted:
        raise ConfigError("local-only inference may not allow hosted data transfer")
    if mode in {"hosted", "hosted-go"} and not allow_hosted:
        raise ConfigError(f"{mode} inference requires allow_hosted_data_transfer: true")


@dataclass(frozen=True)
class SecretsSpec:
    """Validated secret catalog references declared by a project."""

    references: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        normalized = tuple(
            values._str(reference, f"project.secrets.references[{index}]")
            for index, reference in enumerate(self.references)
        )
        object.__setattr__(self, "references", normalized)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy secrets references mapping."""
        return {"references": list(self.references)}


@dataclass(frozen=True)
class BackupSpec:
    """Validated project backup capture categories."""

    sessions: bool = True
    databases: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        sessions = values._bool(self.sessions, "project.backup.sessions")
        databases = tuple(
            values._str(item, f"project.backup.databases[{index}]")
            for index, item in enumerate(self.databases)
        )
        object.__setattr__(self, "sessions", sessions)
        object.__setattr__(self, "databases", databases)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy backup configuration mapping."""
        return {"sessions": self.sessions, "databases": list(self.databases)}


@dataclass(frozen=True)
class ProjectSecuritySpec:
    """Validated project guardrail mode declaration."""

    mode: str = "enforced"

    def __post_init__(self) -> None:
        object.__setattr__(self, "mode", validate_mode(self.mode, "project.security.mode"))

    def to_dict(self) -> dict[str, object]:
        """Return the legacy project security mapping."""
        return {"mode": self.mode}


def _validate_project_template(value: object) -> str:
    template = values._str(value, "project.template")
    if not values.PROFILE_NAME_RE.fullmatch(template):
        raise ConfigError("project.template is not a valid template name")
    return template


@dataclass(frozen=True)
class ProjectSpec:
    """Validated project-owned or legacy project composition manifest."""

    schema_version: int
    name: str
    environment: EnvironmentSpec
    template: str
    network: NetworkSpec
    workspace: WorkspaceContract
    opencode: OpencodeSpec
    inference: InferenceSpec
    secrets: SecretsSpec = field(default_factory=SecretsSpec)
    backup: BackupSpec = field(default_factory=BackupSpec)
    security: ProjectSecuritySpec = field(default_factory=ProjectSecuritySpec)

    def __post_init__(self) -> None:
        _require_component(self.security, ProjectSecuritySpec, "project.security")
        validate_mode(self.security.mode, "project.security.mode")
        if self.schema_version != 1:
            raise ConfigError("project.schema_version must be 1")
        name = values.validate_project_name(self.name, "project.name")
        _require_component(self.environment, EnvironmentSpec, "project.environment")
        template = _validate_project_template(self.template)
        _require_component(self.network, NetworkSpec, "project.network")
        _require_component(self.workspace, WorkspaceContract, "project.workspace")
        _require_component(self.opencode, OpencodeSpec, "project.opencode")
        _require_component(self.inference, InferenceSpec, "project.inference")
        _require_component(self.secrets, SecretsSpec, "project.secrets")
        _require_component(self.backup, BackupSpec, "project.backup")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "template", template)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy project composition mapping representation."""
        return {
            "schema_version": 1,
            "name": self.name,
            "environment": self.environment.to_dict(),
            "template": self.template,
            "network": self.network.to_dict(),
            "workspace": self.workspace.to_dict(),
            "opencode": self.opencode.to_dict(),
            "inference": self.inference.to_dict(),
            "secrets": self.secrets.to_dict(),
            "backup": self.backup.to_dict(),
            "security": self.security.to_dict(),
        }
