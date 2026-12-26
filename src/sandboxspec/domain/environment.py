"""Pure native environment findings, workspace assertions and declaration models.

Safety note: host-exposing workspace, mount, port, secret and option rules are
decided here without I/O; YAML/JSON loading and native ``sbx env`` commands
live in outer adapter modules.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from sandboxspec.domain import variables
from sandboxspec.domain.errors import ConfigError, ConflictError, SecurityBlock
from sandboxspec.domain.guardrails import GuardrailFinding, apply_findings, validate_mode
from sandboxspec.domain.project import ProjectSpec, WorkspaceContract

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
PORT_PROTOCOLS = {"tcp", "tcp4", "tcp6", "udp", "udp4", "udp6"}
MIN_PORT = 1
MAX_PORT = 65535
SECRET_LIKE_RE = re.compile(
    r"(?i)(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|oc_sk_[A-Za-z0-9._-]{8,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)

_ExposureField = tuple[str, str, str]
_NATIVE_EXPOSURE_FIELDS: tuple[_ExposureField, ...] = (
    (
        "additionalWorkspaces",
        "S02",
        "additional workspaces expose host directories to the sandbox",
    ),
    ("mounts", "S02", "kit host mounts are exposed by the managed file"),
    (
        "lifecycle",
        "S07",
        "host lifecycle commands execute on the host with operator privileges",
    ),
    ("mcp", "S03", "MCP declarations register host commands or host-global remote servers"),
    (
        "bindings",
        "S03",
        "credential bindings merge global credential injection approvals",
    ),
)
_SECRET_EXPOSURE_FIELDS: tuple[_ExposureField, ...] = (
    ("value", "S06", "literal secret values are exposed in managed files"),
    ("command", "S07", "host command secret sources execute on the host"),
)
_REGISTRY_EXPOSURE_FIELDS: tuple[_ExposureField, ...] = (
    ("value", "S06", "literal registry credentials are exposed in managed files"),
    ("command", "S07", "host command registry credential sources execute on the host"),
)
_OptionPredicate = Callable[[Mapping[str, object], str], bool]


def _exposure_findings(
    values: Mapping[str, object],
    fields: Sequence[_ExposureField],
    *,
    prefix: str,
    reference: str,
) -> list[GuardrailFinding]:
    findings: list[GuardrailFinding] = []
    for field, code, message in fields:
        if field not in values:
            continue
        path = f"{prefix}.{field}" if prefix else field
        findings.append(GuardrailFinding(code, path, message, reference))
    return findings


def _option_flag_enabled(values: Mapping[str, object], key: str) -> bool:
    return values.get(key) is True


def _option_configured(values: Mapping[str, object], key: str) -> bool:
    return values.get(key) not in (None, [])


def _option_skills_exposed(values: Mapping[str, object], key: str) -> bool:
    return values.get(key) not in (None, "off")


def _option_declared(values: Mapping[str, object], key: str) -> bool:
    return key in values


_SANDBOX_OPTION_RULES: tuple[tuple[str, str, str, _OptionPredicate], ...] = (
    ("gpu", "S03", "GPU passthrough exposes host devices", _option_flag_enabled),
    ("display", "S03", "display passthrough exposes host display", _option_flag_enabled),
    ("usb", "S03", "USB passthrough exposes host devices", _option_configured),
    (
        "writableEnvFiles",
        "S07",
        "writable environment files let the agent change future host-run configuration",
        _option_flag_enabled,
    ),
    (
        "skills",
        "S03",
        "shared agent skills are exposed to the sandbox",
        _option_skills_exposed,
    ),
    (
        "fuse",
        "S03",
        "FUSE access exposes host filesystem capabilities",
        _option_flag_enabled,
    ),
    ("mounts", "S02", "kit host mounts are exposed by managed sandbox options", _option_declared),
)


@dataclass(frozen=True)
class NativeEnvFile:
    """A validated native sbxenv.yaml file and its digest."""

    reference: str
    path: Path
    data: Mapping[str, object]
    sha256: str
    warnings: tuple[GuardrailFinding, ...] = ()


@dataclass(frozen=True)
class SandboxInfo:
    """Validated native inspection data for a sandbox."""

    name: str
    id: str
    agent: str
    state: str
    detached: bool
    cpus: int
    memory: str
    ports: tuple[object, ...]
    workspace: object
    host_mounts: tuple[object, ...]
    runtime_mounts: tuple[object, ...]
    effective_working_dir: str
    secrets: tuple[Mapping[str, object], ...]
    mcp_servers: tuple[object, ...]
    network_scope: str
    raw: Mapping[str, object]


def _as_mapping(value: object, where: str) -> dict[str, object]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise SecurityBlock(f"{where} must be a mapping")
    return cast("dict[str, object]", value)


def _as_list(value: object, where: str) -> list[object]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise SecurityBlock(f"{where} must be a list")
    return cast("list[object]", value)


def _collect_env_findings(env: object, reference: str, findings: list[GuardrailFinding]) -> None:
    values = _as_mapping(env, "env")
    for key, value in values.items():
        if not isinstance(value, str):
            raise SecurityBlock(f"native environment value for {key} must be a string")
        if SECRET_LIKE_RE.search(value):
            findings.append(
                GuardrailFinding(
                    "S06",
                    f"env.{key}",
                    "native environment value looks like a credential",
                    reference,
                )
            )


def _is_valid_port(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and MIN_PORT <= value <= MAX_PORT


def _validate_port_entry(entry: Mapping[str, object], index: int) -> object:
    sandbox = entry.get("sandbox")
    host = entry.get("host")
    protocol = str(entry.get("protocol", "tcp4")).lower()
    host_ip = entry.get("hostIP")
    if not _is_valid_port(sandbox):
        raise SecurityBlock(f"ports[{index}].sandbox must be an integer port")
    if host is not None and not _is_valid_port(host):
        raise SecurityBlock(f"ports[{index}].host must be an integer port")
    if protocol not in PORT_PROTOCOLS:
        raise SecurityBlock(f"ports[{index}].protocol is not supported")
    return host_ip


def _is_non_loopback_port_host_ip(host_ip: object) -> bool:
    return host_ip is not None and (not isinstance(host_ip, str) or host_ip not in LOOPBACK_HOSTS)


def _collect_port_findings(ports: object, reference: str, findings: list[GuardrailFinding]) -> None:
    entries = _as_list(ports, "ports")
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise SecurityBlock(f"ports[{index}] must be a mapping")
        host_ip = _validate_port_entry(cast("Mapping[str, object]", entry), index)
        if _is_non_loopback_port_host_ip(host_ip):
            findings.append(
                GuardrailFinding(
                    "S05",
                    f"ports[{index}].hostIP",
                    "hostIP is not a loopback address; broad port publication is exposed",
                    reference,
                )
            )


def _collect_secret_entry(
    service: str,
    entry: Mapping[str, object],
    reference: str,
    findings: list[GuardrailFinding],
) -> None:
    findings.extend(
        _exposure_findings(
            entry,
            _SECRET_EXPOSURE_FIELDS,
            prefix=f"secrets.{service}",
            reference=reference,
        )
    )
    if not any(field in entry for field in ("ref", "value", "command")):
        raise SecurityBlock(f"secrets.{service} must use a native vault ref")
    ref = entry.get("ref")
    if ref is None:
        return
    if not isinstance(ref, str):
        raise SecurityBlock(f"secrets.{service}.ref must be a string")
    if not ref.startswith(("op://", "awssm://")):
        findings.append(
            GuardrailFinding(
                "S06",
                f"secrets.{service}.ref",
                "unrecognized vault reference form; native validation will decide",
                reference,
            )
        )


def _collect_secrets_findings(
    secrets: object, reference: str, findings: list[GuardrailFinding]
) -> None:
    entries = _as_mapping(secrets, "secrets")
    for service, entry in entries.items():
        if not isinstance(entry, dict):
            raise SecurityBlock(f"secrets.{service} must be a mapping")
        _collect_secret_entry(service, cast("Mapping[str, object]", entry), reference, findings)


def _collect_sandbox_options_findings(
    options: object,
    reference: str,
    findings: list[GuardrailFinding],
) -> None:
    values = _as_mapping(options, "sandboxOptions")
    findings.extend(
        GuardrailFinding(
            "S03",
            f"sandboxOptions.{unsupported}",
            f"custom {unsupported} is not independently verified by this automation",
            reference,
        )
        for unsupported in ("template", "profile")
        if unsupported in values
    )
    for field, code, message, predicate in _SANDBOX_OPTION_RULES:
        if predicate(values, field):
            findings.append(GuardrailFinding(code, f"sandboxOptions.{field}", message, reference))


def _registry_candidates(
    name: str, entry: Mapping[str, object]
) -> list[tuple[str, Mapping[str, object]]]:
    candidates: list[tuple[str, Mapping[str, object]]] = [(f"registries.{name}", entry)]
    for nested in ("secret", "username"):
        value = entry.get(nested)
        if value is not None:
            if not isinstance(value, dict):
                raise SecurityBlock(f"registries.{name}.{nested} must be a mapping")
            candidates.append((f"registries.{name}.{nested}", cast("Mapping[str, object]", value)))
    return candidates


def _collect_registry_findings(
    registries_value: object, reference: str, findings: list[GuardrailFinding]
) -> None:
    registries = _as_mapping(registries_value, "registries")
    for name, entry in registries.items():
        if not isinstance(entry, dict):
            raise SecurityBlock(f"registries.{name} must be a mapping")
        for where, block in _registry_candidates(name, cast("Mapping[str, object]", entry)):
            findings.extend(
                _exposure_findings(
                    block,
                    _REGISTRY_EXPOSURE_FIELDS,
                    prefix=where,
                    reference=reference,
                )
            )


def _validate_host_workspace_clone(options: Mapping[str, object], reference: str) -> None:
    clone = options.get("clone", False)
    if not isinstance(clone, bool):
        raise SecurityBlock(f"{reference}: workspace.clone must be a boolean")
    if clone:
        raise SecurityBlock(
            f"{reference}: workspace clone mode is not a host mount; omit clone under mount: host"
        )


def _host_workspace_options(value: object, reference: str) -> object:
    if not isinstance(value, dict):
        return value
    options = cast("dict[str, object]", value)
    allowed = {"path", "clone"}
    unknown = sorted(set(options) - allowed)
    if unknown:
        raise SecurityBlock(
            f"{reference}: unsupported workspace fields under host contract: {', '.join(unknown)}"
        )
    _validate_host_workspace_clone(options, reference)
    return options.get("path")


def _host_workspace_path(value: object, reference: str) -> str:
    value = _host_workspace_options(value, reference)
    if not isinstance(value, str) or not value:
        raise SecurityBlock(f"{reference}: workspace must declare a path string or object")
    if "${{" in value:
        raise SecurityBlock(
            f"{reference}: workspace path may not use native variable expressions "
            "under the host mount contract"
        )
    return value


def _resolve_host_workspace_path(value: str, reference: str, env_path: str | Path | None) -> Path:
    path = Path(value)
    if path.is_absolute():
        return path.resolve(strict=False)
    if env_path is None:
        raise SecurityBlock(
            f"{reference}: cannot resolve a relative workspace path without the layer file path"
        )
    return (Path(env_path).parent / path).resolve(strict=False)


def _validate_host_workspace_declaration(
    value: object,
    reference: str,
    *,
    host_root: str | Path,
    env_path: str | Path | None,
) -> None:
    declared = _host_workspace_path(value, reference)
    resolved = _resolve_host_workspace_path(declared, reference, env_path)
    expected = Path(host_root).resolve(strict=False)
    if resolved != expected:
        raise SecurityBlock(
            f"{reference}: host-mounted workspace must resolve to the project root "
            f"{expected}; resolved to {resolved}"
        )


def _validate_native_environment_header(data: Mapping[str, object], reference: str) -> None:
    if data.get("schemaVersion") != "1":
        raise SecurityBlock(f'{reference}: schemaVersion must be the string "1"')
    if data.get("agent") != "opencode":
        raise SecurityBlock(f"{reference}: agent must be opencode in this release")
    name = data.get("name")
    if name is not None and not isinstance(name, str):
        raise SecurityBlock(f"{reference}: name must be a string")


def _collect_workspace_findings(
    data: Mapping[str, object],
    reference: str,
    *,
    host_root: str | Path | None,
    env_path: str | Path | None,
    findings: list[GuardrailFinding],
) -> None:
    if "workspace" not in data:
        return
    if host_root is not None:
        _validate_host_workspace_declaration(
            data["workspace"],
            reference,
            host_root=host_root,
            env_path=env_path,
        )
        return
    findings.append(
        GuardrailFinding(
            "S02",
            "workspace",
            "a host workspace mount is exposed (mountless is enforced by default)",
            reference,
        )
    )


def validate_native_environment(
    data: Mapping[str, object],
    reference: str,
    *,
    mode: str = "enforced",
    host_root: str | Path | None = None,
    env_path: str | Path | None = None,
) -> list[GuardrailFinding]:
    """Validate a native environment file and apply mode-sensitive guardrails.

    Structural native requirements are always checked. Host-exposing vendor
    features produce findings that raise in ``enforced`` mode and are returned
    as warnings in ``warn`` mode. ``kits`` is passed through to the native
    validator without repository-specific source restrictions. When
    ``host_root`` is provided, the project declares a first-class host-mounted
    workspace contract: a native ``workspace`` declaration is accepted only if
    it resolves exactly to ``host_root`` and is not reported as a finding;
    other host-exposing fields keep their mode-sensitive behavior.

    Args:
        data: Parsed native environment mapping.
        reference: Repository-relative layer reference for finding sources.
        mode: Guardrail mode (enforced or warn).
        host_root: Resolved project root for a reviewed host workspace contract.
        env_path: Layer file path used to resolve relative workspace declarations.

    Returns:
        Accepted warning findings (empty in enforced mode).

    Raises:
        SecurityBlock: Structural validation failed, a host workspace declaration
            did not resolve to the project root, or enforced mode found
            host-exposing features.
        ConfigError: The guardrail mode is invalid.
    """
    mode = validate_mode(mode)
    _validate_native_environment_header(data, reference)
    findings: list[GuardrailFinding] = []
    _collect_workspace_findings(
        data,
        reference,
        host_root=host_root,
        env_path=env_path,
        findings=findings,
    )
    findings.extend(
        _exposure_findings(data, _NATIVE_EXPOSURE_FIELDS, prefix="", reference=reference)
    )
    _collect_env_findings(data.get("env"), reference, findings)
    _collect_port_findings(data.get("ports"), reference, findings)
    _collect_secrets_findings(data.get("secrets"), reference, findings)
    _collect_sandbox_options_findings(data.get("sandboxOptions"), reference, findings)
    if "registries" in data:
        _collect_registry_findings(data["registries"], reference, findings)
    return apply_findings(findings, mode)


def _merge_env_entry(
    merged: dict[str, str],
    env_file: NativeEnvFile,
    key: object,
    value: object,
) -> None:
    if not isinstance(key, str) or not isinstance(value, str):
        raise ConfigError(f"{env_file.reference}: env keys and values must be strings")
    if key in variables.RESERVED_VARIABLES:
        raise ConfigError(f"{env_file.reference}: env.{key} is a reserved variable name")
    merged[key] = value


def _merge_env_layer(merged: dict[str, str], env_file: NativeEnvFile) -> None:
    env = env_file.data.get("env")
    if env is None:
        return
    if not isinstance(env, dict):
        raise ConfigError(f"{env_file.reference}: env must be a mapping")
    for key, value in cast("Mapping[object, object]", env).items():
        _merge_env_entry(merged, env_file, key, value)


def collect_variables(files: Sequence[NativeEnvFile]) -> dict[str, str]:
    """Return merged project env values for strict configuration interpolation.

    Later native environment layers override earlier keys, matching native env
    layering. Reserved built-in names are rejected so project env cannot override
    endpoint-derived variables.
    """
    merged: dict[str, str] = {}
    for env_file in files:
        _merge_env_layer(merged, env_file)
    return merged


def declared_kits(files: Sequence[NativeEnvFile]) -> list[dict[str, object]]:
    """Return declared native kit entries grouped by ordered environment layer."""
    return [
        {
            "environment_file": env.reference,
            "entries": env.data["kits"],
        }
        for env in files
        if "kits" in env.data and env.data["kits"] is not None
    ]


def composition_hashes(files: Sequence[NativeEnvFile]) -> dict[str, str]:
    """Return reference-to-SHA-256 hashes for native environment files."""
    return {env.reference: env.sha256 for env in files}


def _bracketed_host(left: str) -> str:
    return left[1 : left.find("]")] if "]" in left else left


def _port_host_ip_from_text(port: str) -> str:
    left = port.split("->", 1)[0]
    if left.startswith("["):
        return _bracketed_host(left)
    return left.rsplit(":", 1)[0] if ":" in left else left


def _port_host_ip(sandbox: str, port: object) -> object:
    if isinstance(port, dict):
        port_record = cast("Mapping[object, object]", port)
        return port_record.get("host_ip") or port_record.get("hostIP")
    if isinstance(port, str):
        return _port_host_ip_from_text(port)
    raise SecurityBlock(f"sandbox {sandbox} has an unrecognized port record: {port!r}")


def _collect_port_and_mcp_findings(info: SandboxInfo, findings: list[GuardrailFinding]) -> None:
    for port in info.ports:
        host_ip = _port_host_ip(info.name, port)
        if host_ip is not None and str(host_ip) not in LOOPBACK_HOSTS:
            findings.append(
                GuardrailFinding(
                    "S05",
                    "ports",
                    f"sandbox {info.name} publishes a port on a non-loopback address: {host_ip}",
                )
            )
    if info.mcp_servers:
        findings.append(
            GuardrailFinding(
                "S03",
                "mcp_servers",
                f"sandbox {info.name} has MCP registrations; review before managed activation",
            )
        )


def assert_mountless(info: SandboxInfo, *, mode: str = "enforced") -> list[GuardrailFinding]:
    """Inspect sandbox isolation state and apply the project guardrail mode.

    Returns accepted warnings in ``warn`` mode and raises ``SecurityBlock`` in
    ``enforced`` mode. Unparseable inspection records remain hard failures.
    """
    mode = validate_mode(mode)
    if info.agent != "opencode":
        raise SecurityBlock(f"sandbox {info.name} is not an opencode sandbox")
    findings: list[GuardrailFinding] = []
    if info.workspace not in (None, "", {}):
        findings.append(
            GuardrailFinding(
                "S02",
                "workspace",
                f"sandbox {info.name} has a host workspace mount: {info.workspace!r}",
            )
        )
    if info.host_mounts:
        findings.append(
            GuardrailFinding(
                "S02",
                "host_mounts",
                f"sandbox {info.name} has host mounts: {info.host_mounts!r}",
            )
        )
    if info.runtime_mounts:
        findings.append(
            GuardrailFinding(
                "S02",
                "runtime_mounts",
                f"sandbox {info.name} has runtime mounts: {info.runtime_mounts!r}",
            )
        )
    _collect_port_and_mcp_findings(info, findings)
    return apply_findings(findings, mode)


def _normalize_workspace_value(value: object, *, what: str) -> str | None:
    if value in (None, "", {}):
        return None
    if isinstance(value, dict):
        candidate = value.get("host_path", value.get("path", value.get("source")))
        if not isinstance(candidate, str) or not candidate:
            raise SecurityBlock(f"unrecognized sandbox {what} record: {value!r}")
        value = candidate
    if not isinstance(value, str):
        raise SecurityBlock(f"unrecognized sandbox {what} record: {value!r}")
    return str(Path(value).resolve(strict=False))


def _mount_entry_matches(entry: object, expected: str) -> bool:
    if isinstance(entry, str):
        return str(Path(entry).resolve(strict=False)) == expected
    if isinstance(entry, dict):
        for key in ("source", "host_path", "path", "target"):
            value = entry.get(key)
            if isinstance(value, str) and str(Path(value).resolve(strict=False)) == expected:
                return True
    return False


def _is_read_only_sbxenv_mount(entry: object, root: str) -> bool:
    # sbx 0.57 re-mounts the project's environment file read-only over the writable
    # root mount. It exposes nothing new; any other shape stays rejected.
    if not isinstance(entry, dict) or entry.get("read_only") is not True:
        return False
    source = entry.get("host_path")
    if not isinstance(source, str) or entry.get("container_target") != source:
        return False
    path = Path(source).resolve(strict=False)
    return path.parent == Path(root) / ".sandbox" and path.name.endswith(".sbxenv.yaml")


def _assert_host_workspace(
    info: SandboxInfo, expected_root: str, mode: str
) -> list[GuardrailFinding]:
    if info.agent != "opencode":
        raise SecurityBlock(f"sandbox {info.name} is not an opencode sandbox")
    expected = str(Path(expected_root).resolve(strict=False))
    observed = _normalize_workspace_value(info.workspace, what="workspace")
    if observed is None:
        raise SecurityBlock(
            f"sandbox {info.name} is mountless; the reviewed workspace contract requires "
            f"a host mount of {expected}"
        )
    if observed != expected:
        raise SecurityBlock(
            f"sandbox {info.name} workspace mount {info.workspace!r} does not match "
            f"the reviewed project root {expected}"
        )
    working = _normalize_workspace_value(
        info.effective_working_dir, what="effective working directory"
    )
    if working != expected:
        raise SecurityBlock(
            f"sandbox {info.name} effective working directory {info.effective_working_dir!r} "
            f"does not match the reviewed project root {expected}"
        )
    if info.runtime_mounts:
        raise SecurityBlock(
            f"sandbox {info.name} has unexpected runtime mounts: {info.runtime_mounts!r}"
        )
    for mount in info.host_mounts:
        if not (
            _mount_entry_matches(mount, expected) or _is_read_only_sbxenv_mount(mount, expected)
        ):
            raise SecurityBlock(
                f"sandbox {info.name} has unexpected host mounts beyond the project root: "
                f"{info.host_mounts!r}"
            )
    findings: list[GuardrailFinding] = []
    _collect_port_and_mcp_findings(info, findings)
    return apply_findings(findings, mode)


def assert_workspace_contract(
    info: SandboxInfo,
    workspace: WorkspaceContract,
    *,
    mode: str = "enforced",
) -> list[GuardrailFinding]:
    """Assert the inspection matches the reviewed mountless or host workspace contract.

    A host-mounted contract is verified against the resolved project root in
    both guardrail modes: a missing or different workspace mount, a mountless
    sandbox, a different effective working directory, or unexpected mounts are
    hard failures. The one extra mount accepted is a read-only
    ``<root>/.sandbox/*.sbxenv.yaml`` file, which native ``sbx`` adds itself.
    Mode-sensitive port and MCP findings continue to follow the
    project guardrail mode.

    Args:
        info: Validated native inspection data.
        workspace: Normalized project workspace contract.
        mode: Project guardrail mode (enforced or warn).

    Returns:
        Accepted warning findings from the guardrail mode.

    Raises:
        SecurityBlock: The observed workspace does not match the contract or
            enforced mode found mode-sensitive issues.
        ConfigError: The guardrail mode is invalid.
    """
    validated_mode = validate_mode(mode)
    mount = workspace.mount
    if mount == "host":
        expected = workspace.directory
        if not isinstance(expected, str) or not expected:
            raise SecurityBlock("host workspace contract is missing its project root directory")
        return _assert_host_workspace(info, expected, validated_mode)
    if mount != "none":
        raise SecurityBlock(f"unsupported workspace mount contract: {mount!r}")
    return assert_mountless(info, mode=validated_mode)


def assert_project_identity(
    info: SandboxInfo,
    project: ProjectSpec,
    *,
    expected_id: str | None = None,
    mode: str | None = None,
) -> list[GuardrailFinding]:
    """Assert sandbox identity and return mode-accepted inspection warnings."""
    project_mode = validate_mode(mode if mode is not None else project.security.mode)
    if info.name != project.name:
        raise ConflictError(f"sandbox name mismatch: {info.name} != {project.name}")
    if expected_id and info.id != expected_id:
        raise ConflictError(
            f"sandbox identity changed for {info.name}: {info.id} != receipt {expected_id}"
        )
    if info.agent != "opencode":
        raise SecurityBlock(f"sandbox {info.name} agent is {info.agent!r}, not opencode")
    return assert_workspace_contract(info, project.workspace, mode=project_mode)
