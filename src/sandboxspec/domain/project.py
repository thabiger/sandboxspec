"""Frozen project manifest specs, workspace contracts and manifest invariants.

Constructors re-validate structural invariants with the existing configuration
error messages. File loading, path containment and URL parsing happen at the
adapter boundary; models use the stdlib URL parser directly for validation.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import cast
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


def inference_endpoint_destination(
    endpoint: str,
    where: str = "inference endpoint",
) -> str:
    """Return the exact ``host:port`` destination for a local inference endpoint."""
    return values.inference_endpoint_destination(endpoint, where, parse_url=urlparse)


def normalize_inference_endpoint(
    endpoint: str,
    where: str = "project.inference.local.endpoint",
) -> tuple[str, str]:
    """Validate and normalize a local inference endpoint for a project."""
    return values.normalize_inference_endpoint(
        endpoint,
        where,
        parse_url=urlparse,
    )


def normalize_local_endpoint(endpoint: str) -> tuple[str, str]:
    """Validate and normalize the declared project local inference endpoint."""
    return normalize_inference_endpoint(endpoint, "project.inference.local.endpoint")


@dataclass(frozen=True)
class ProjectSource:
    """Typed provenance of a project-owned or legacy configuration."""

    layout: str
    project_root: str

    def to_dict(self) -> dict[str, str]:
        """Return the legacy receipt source mapping."""
        return {"layout": self.layout, "project_root": self.project_root}


def resolve_project_source(
    catalog_root: str | Path,
    project_root: str | Path | None,
) -> ProjectSource:
    """Return typed provenance for the project-owned or legacy configuration."""
    root = Path(project_root) if project_root is not None else Path(catalog_root)
    return ProjectSource(
        layout="workspace" if project_root is not None else "legacy",
        project_root=str(root.resolve()),
    )


def project_source_for(
    catalog_root: str | Path,
    project_root: str | Path | None,
) -> ProjectSource:
    """Return typed provenance for the project-owned or legacy configuration."""
    return resolve_project_source(catalog_root, project_root)


@dataclass(frozen=True)
class WorkspaceReceipt:
    """Typed workspace mount and directory pair recorded in receipts."""

    mount: str
    directory: str

    def to_dict(self) -> dict[str, str]:
        """Return the legacy receipt workspace mapping."""
        return {"mount": self.mount, "directory": self.directory}


def workspace_contract_record(workspace: WorkspaceContract) -> dict[str, str]:
    """Return the legacy receipt workspace mapping for a validated contract."""
    return {"mount": workspace.mount, "directory": workspace.directory}


def receipt_workspace(workspace: WorkspaceContract) -> WorkspaceReceipt:
    """Return the receipt workspace projection for a validated contract."""
    return WorkspaceReceipt(mount=workspace.mount, directory=workspace.directory)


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


def _host_workspace_directory(directory: object) -> str:
    text = values._str(directory, "project.workspace.directory")
    path = Path(text)
    if not path.is_absolute():
        raise ConfigError(f"project.workspace.directory must be an absolute host path: {text!r}")
    if path.resolve() in {Path("/"), Path.home().resolve()}:
        raise ConfigError(
            "project.workspace.mount: host may not mount the filesystem root or home directory"
        )
    return text


def _guest_workspace_directory(directory: object) -> str:
    text = values.validate_guest_path(directory, "project.workspace.directory")
    if not text.startswith("/home/agent/"):
        raise ConfigError("project.workspace.directory must be beneath /home/agent")
    return text


def _validated_workspace_directory(mount: str, directory: object, git: WorkspaceGitSpec) -> str:
    if mount == "host":
        text = _host_workspace_directory(directory)
        _validate_git_mode(git.mode, {"existing"})
        return text
    text = _guest_workspace_directory(directory)
    _validate_git_mode(git.mode, {"init", "clone", "empty"})
    return text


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
        directory = _validated_workspace_directory(mount, self.directory, self.git)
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


RECEIPT_SCHEMA = 1
BACKUP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_RECEIPT_PROJECT_RE = re.compile(r"[a-z][a-z0-9-]{0,46}[a-z0-9]?")
_RECEIPT_FIELD_ORDER = (
    "schema_version",
    "project",
    "status",
    "updated_at",
    "security_mode",
    "workspace",
    "source",
    "kits",
    "accepted_warnings",
    "config_hashes",
    "sandbox",
    "policy",
    "template",
    "opencode",
    "connection",
    "inference",
    "notes",
    "last_backup",
    "restore",
    "removed_at",
)
_RECEIPT_FROZEN_FIELDS = (
    "workspace",
    "source",
    "kits",
    "accepted_warnings",
    "config_hashes",
    "sandbox",
    "policy",
    "template",
    "opencode",
    "connection",
    "inference",
    "notes",
    "last_backup",
    "restore",
)
_RECEIPT_DEFAULTS: dict[str, object] = {
    "schema_version": RECEIPT_SCHEMA,
    "project": "",
    "status": "",
    "updated_at": None,
    "security_mode": None,
    "workspace": None,
    "source": None,
    "kits": None,
    "accepted_warnings": None,
    "config_hashes": None,
    "sandbox": None,
    "policy": None,
    "template": None,
    "opencode": None,
    "connection": None,
    "inference": None,
    "notes": None,
    "last_backup": None,
    "restore": None,
    "removed_at": None,
}
_BACKUP_ENTRY_REQUIRED = ("backup_id", "project", "path", "created_at", "complete")
_BACKUP_ENTRY_FIELD_ORDER = (*_BACKUP_ENTRY_REQUIRED, "restore_test_status")


def validate_backup_id(value: str) -> str:
    """Validate a backup ID suitable for a state directory."""
    if not isinstance(value, str) or not BACKUP_ID_RE.fullmatch(value):
        raise ConfigError(f"invalid backup id: {value!r}")
    return value


def validate_receipt_project(project: str) -> str:
    """Validate the project name used in a receipt filename."""
    if not isinstance(project, str) or not _RECEIPT_PROJECT_RE.fullmatch(project):
        raise ConfigError(f"invalid project name for receipt: {project!r}")
    return project


def _freeze_json(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze_json(child) for key, child in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(child) for child in value)
    return value


def thaw_json(value: object) -> object:
    """Return a plain mutable JSON value from a frozen receipt value."""
    if isinstance(value, Mapping):
        return {key: thaw_json(child) for key, child in value.items()}
    if isinstance(value, tuple):
        return [thaw_json(child) for child in value]
    return value


def _hashable_json(value: object) -> object:
    if isinstance(value, Mapping):
        return tuple(sorted((str(key), _hashable_json(child)) for key, child in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(_hashable_json(child) for child in value)
    return value


def _optional_text(data: Mapping[str, object], key: str) -> str | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError(f"receipt.{key} must be a string")
    return value


def _optional_mapping(data: Mapping[str, object], key: str) -> Mapping[str, object] | None:
    value = data.get(key)
    if value is None:
        return None
    return cast("Mapping[str, object]", value)


def _optional_sequence(data: Mapping[str, object], key: str) -> tuple[object, ...] | None:
    value = data.get(key)
    if value is None:
        return None
    return cast("tuple[object, ...]", value)


def _validate_receipt_schema(schema: object) -> None:
    if isinstance(schema, bool) or not isinstance(schema, int) or schema != RECEIPT_SCHEMA:
        raise ConfigError("receipt.schema_version must be 1")


def _validate_receipt_project_field(project: object) -> None:
    if not isinstance(project, str):
        raise ConfigError("receipt.project must be a string")
    if project:
        validate_receipt_project(project)


def _validate_receipt_optional_text(value: object, name: str) -> None:
    if value is not None and not isinstance(value, str):
        raise ConfigError(f"receipt.{name} must be a string")


def _validate_receipt_header(receipt: Receipt) -> None:
    _validate_receipt_schema(receipt.schema_version)
    _validate_receipt_project_field(receipt.project)
    if not isinstance(receipt.status, str):
        raise ConfigError("receipt.status must be a string")
    _validate_receipt_optional_text(receipt.updated_at, "updated_at")
    _validate_receipt_optional_text(receipt.removed_at, "removed_at")


def _receipt_field_included(name: str, value: object, present: frozenset[str] | None) -> bool:
    if present is None:
        return value is not None
    return name in present or value != _RECEIPT_DEFAULTS[name]


def _receipt_known_fields(receipt: Receipt, present: frozenset[str] | None) -> dict[str, object]:
    result: dict[str, object] = {}
    for name in _RECEIPT_FIELD_ORDER:
        value = getattr(receipt, name)
        if _receipt_field_included(name, value, present):
            result[name] = thaw_json(value)
    return result


@dataclass(frozen=True, eq=False)
class Receipt(Mapping[str, object]):
    """Immutable ownership receipt with conversion to the legacy JSON mapping.

    Known receipt fields are typed attributes; unknown legacy keys stay in
    ``extra`` and round-trip unchanged. Nested JSON values are frozen into
    read-only mappings and tuples while ``to_dict`` returns plain JSON values
    in the legacy canonical key order.
    """

    schema_version: int = RECEIPT_SCHEMA
    project: str = ""
    status: str = ""
    updated_at: str | None = None
    security_mode: str | None = None
    workspace: Mapping[str, object] | None = None
    source: Mapping[str, object] | None = None
    kits: tuple[object, ...] | None = None
    accepted_warnings: tuple[object, ...] | None = None
    config_hashes: Mapping[str, object] | None = None
    sandbox: Mapping[str, object] | None = None
    policy: Mapping[str, object] | None = None
    template: Mapping[str, object] | None = None
    opencode: Mapping[str, object] | None = None
    connection: Mapping[str, object] | None = None
    inference: Mapping[str, object] | None = None
    notes: tuple[str, ...] | None = None
    last_backup: Mapping[str, object] | None = None
    restore: Mapping[str, object] | None = None
    removed_at: str | None = None
    extra: Mapping[str, object] = field(default_factory=dict)
    _present_fields: frozenset[str] | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        _validate_receipt_header(self)
        if self.security_mode is not None:
            object.__setattr__(
                self, "security_mode", validate_mode(self.security_mode, "receipt.security_mode")
            )
        for name in _RECEIPT_FROZEN_FIELDS:
            object.__setattr__(self, name, _freeze_json(getattr(self, name)))
        if not isinstance(self.extra, Mapping):
            raise ConfigError("receipt.extra must be a mapping")
        object.__setattr__(self, "extra", _freeze_json(self.extra))

    @classmethod
    def from_dict(cls, value: Mapping[str, object] | Receipt) -> Receipt:
        """Build a validated receipt from a legacy JSON mapping."""
        if isinstance(value, Receipt):
            return value
        if not isinstance(value, Mapping):
            raise ConfigError("receipt must be a mapping")
        data = dict(value)
        if not all(isinstance(key, str) for key in data):
            raise ConfigError("receipt keys must be strings")
        schema_version = data.get("schema_version", RECEIPT_SCHEMA)
        if isinstance(schema_version, bool) or not isinstance(schema_version, int):
            raise ConfigError("receipt.schema_version must be 1")
        project = data.get("project", "")
        status = data.get("status", "")
        if not isinstance(project, str):
            raise ConfigError("receipt.project must be a string")
        if not isinstance(status, str):
            raise ConfigError("receipt.status must be a string")
        known = set(_RECEIPT_FIELD_ORDER)
        extras = {key: child for key, child in data.items() if key not in known}
        return cls(
            schema_version=schema_version,
            project=project,
            status=status,
            updated_at=_optional_text(data, "updated_at"),
            security_mode=_optional_text(data, "security_mode"),
            workspace=_optional_mapping(data, "workspace"),
            source=_optional_mapping(data, "source"),
            kits=_optional_sequence(data, "kits"),
            accepted_warnings=_optional_sequence(data, "accepted_warnings"),
            config_hashes=_optional_mapping(data, "config_hashes"),
            sandbox=_optional_mapping(data, "sandbox"),
            policy=_optional_mapping(data, "policy"),
            template=_optional_mapping(data, "template"),
            opencode=_optional_mapping(data, "opencode"),
            connection=_optional_mapping(data, "connection"),
            inference=_optional_mapping(data, "inference"),
            notes=cast("tuple[str, ...] | None", _optional_sequence(data, "notes")),
            last_backup=_optional_mapping(data, "last_backup"),
            restore=_optional_mapping(data, "restore"),
            removed_at=_optional_text(data, "removed_at"),
            extra=extras,
            _present_fields=frozenset(data),
        )

    def with_updates(self, **changes: object) -> Receipt:
        """Return a new receipt with legacy fields replaced or added."""
        data = self.to_dict()
        data.update(changes)
        return Receipt.from_dict(data)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy plain JSON mapping with canonical field order."""
        result = _receipt_known_fields(self, self._present_fields)
        for key, child in self.extra.items():
            result[key] = thaw_json(child)
        return result

    def __getitem__(self, key: str) -> object:
        return self.to_dict()[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self.to_dict())

    def __len__(self) -> int:
        return len(self.to_dict())

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Receipt):
            return self._signature() == other._signature()
        if isinstance(other, Mapping):
            return self.to_dict() == thaw_json(other)
        return NotImplemented

    def __hash__(self) -> int:
        return hash(_hashable_json(self._signature()))

    def _signature(self) -> tuple[object, ...]:
        return *(getattr(self, name) for name in _RECEIPT_FIELD_ORDER), self.extra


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


def receipt_config_hashes(receipt: Receipt | None) -> Mapping[str, object]:
    """Return recorded configuration hashes from a typed receipt."""
    if not receipt:
        return {}
    hashes = receipt.config_hashes if "config_hashes" in receipt else {}
    return hashes if isinstance(hashes, Mapping) else {}


def receipt_security_mode(receipt: Receipt | None) -> str | None:
    """Return the recorded security mode, defaulting legacy receipts to enforced."""
    if receipt is None:
        return None
    if "security_mode" in receipt:
        return receipt.security_mode
    return "enforced"


def _inference_reason(receipt: Receipt | None, inference: InferenceSpec) -> str | None:
    recorded = receipt.inference if receipt else None
    if recorded == inference.to_dict():
        return None
    return "inference configuration changed; review policy and recreate if credential scope changed"


def _connection_reason(receipt: Receipt | None, opencode: OpencodeSpec) -> str | None:
    recorded = receipt.connection if receipt else None
    expected = {
        "strategy": opencode.connection,
        "host_port": opencode.host_port,
    }
    if recorded == expected:
        return None
    return "OpenCode connection strategy or host port changed"


def _workspace_reason(receipt: Receipt | None, workspace: WorkspaceContract) -> str | None:
    if not receipt:
        return None
    expected = receipt_workspace(workspace).to_dict()
    recorded = receipt.workspace
    if recorded is None:
        return (
            "workspace mount contract changed (creation-time option)"
            if expected["mount"] == "host"
            else None
        )
    if recorded == expected:
        return None
    return "workspace mount contract changed (creation-time option)"


@dataclass(frozen=True)
class RecreationCheck:
    """Inputs for determining whether a project requires recreation or migration.

    Args:
        environment_hashes: Current reference-to-digest native environment hashes.
        receipt: Recorded ownership receipt, or None when absent.
        inference: Desired inference composition.
        opencode: Desired OpenCode connection composition.
        workspace: Desired workspace mount contract.
    """

    environment_hashes: Mapping[str, str]
    receipt: Receipt | None
    inference: InferenceSpec
    opencode: OpencodeSpec
    workspace: WorkspaceContract


def recreation_reasons(check: RecreationCheck) -> list[str]:
    """Return reasons the project requires recreation or migration.

    Args:
        check: Current hashes, receipt and desired project composition.

    Returns:
        Ordered blocking reasons; empty when the existing sandbox matches.
    """
    reasons: list[str] = []
    if receipt_config_hashes(check.receipt).get("environment") != check.environment_hashes:
        reasons.append("native environment layers changed (creation-time options or ports)")
    if not check.receipt:
        reasons.append("no ownership receipt exists for this sandbox")
    reasons.extend(
        reason
        for reason in (
            _inference_reason(check.receipt, check.inference),
            _connection_reason(check.receipt, check.opencode),
            _workspace_reason(check.receipt, check.workspace),
        )
        if reason is not None
    )
    return reasons


@dataclass(frozen=True, eq=False)
class BackupIndexEntry(Mapping[str, object]):
    """Immutable backup index record preserving legacy key order and unknown fields."""

    backup_id: str
    project: str
    path: str
    created_at: str
    complete: bool
    restore_test_status: str | None = None
    extra: Mapping[str, object] = field(default_factory=dict)
    _present_fields: frozenset[str] | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        validate_backup_id(self.backup_id)
        for name in ("project", "path", "created_at"):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise ConfigError(f"backup index entry {name} must be a string")
        if not isinstance(self.complete, bool):
            raise ConfigError("backup index entry complete must be a boolean")
        if self.restore_test_status is not None and not isinstance(self.restore_test_status, str):
            raise ConfigError("backup index entry restore_test_status must be a string")
        if not isinstance(self.extra, Mapping):
            raise ConfigError("backup index entry extra must be a mapping")
        object.__setattr__(self, "extra", _freeze_json(self.extra))

    @classmethod
    def from_dict(cls, value: Mapping[str, object] | BackupIndexEntry) -> BackupIndexEntry:
        """Build a backup index entry from a legacy JSON mapping."""
        if isinstance(value, BackupIndexEntry):
            return value
        if not isinstance(value, Mapping):
            raise ConfigError("backup index entry must be a mapping")
        data = dict(value)
        for key in _BACKUP_ENTRY_REQUIRED:
            if key not in data:
                raise ConfigError(f"backup index entry missing required field: {key}")
        backup_id = data["backup_id"]
        project = data["project"]
        path = data["path"]
        created_at = data["created_at"]
        complete = data["complete"]
        restore_test_status = data.get("restore_test_status")
        known = set(_BACKUP_ENTRY_FIELD_ORDER)
        extras = {key: child for key, child in data.items() if key not in known}
        return cls(
            backup_id=cast("str", backup_id),
            project=cast("str", project),
            path=cast("str", path),
            created_at=cast("str", created_at),
            complete=cast("bool", complete),
            restore_test_status=cast("str | None", restore_test_status),
            extra=extras,
            _present_fields=frozenset(data),
        )

    def with_updates(self, **changes: object) -> BackupIndexEntry:
        """Return a new entry with fields replaced or added."""
        data = self.to_dict()
        data.update(changes)
        return BackupIndexEntry.from_dict(data)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy plain JSON mapping with canonical key order."""
        result: dict[str, object] = {
            "backup_id": self.backup_id,
            "project": self.project,
            "path": self.path,
            "created_at": self.created_at,
            "complete": self.complete,
        }
        include_status = self.restore_test_status is not None or (
            self._present_fields is not None and "restore_test_status" in self._present_fields
        )
        if include_status:
            result["restore_test_status"] = self.restore_test_status
        for key, child in self.extra.items():
            result[key] = thaw_json(child)
        return result

    def __getitem__(self, key: str) -> object:
        return self.to_dict()[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self.to_dict())

    def __len__(self) -> int:
        return len(self.to_dict())

    def __eq__(self, other: object) -> bool:
        if isinstance(other, BackupIndexEntry):
            return self._signature() == other._signature()
        if isinstance(other, Mapping):
            return self.to_dict() == thaw_json(other)
        return NotImplemented

    def __hash__(self) -> int:
        return hash(_hashable_json(self._signature()))

    def _signature(self) -> tuple[object, ...]:
        return (
            self.backup_id,
            self.project,
            self.path,
            self.created_at,
            self.complete,
            self.restore_test_status,
            self.extra,
        )
