"""Native sbxenv.yaml handling, identity checks and mountless verification."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lib import config
from lib.errors import CapabilityError, ConflictError, RuntimeFailure, SecurityBlock
from lib.guardrails import GuardrailFinding, apply_findings, validate_mode
from lib.runner import Runner, redact_text

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
PORT_PROTOCOLS = {"tcp", "tcp4", "tcp6", "udp", "udp4", "udp6"}
SECRET_LIKE_RE = re.compile(
    r"(?i)(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|oc_sk_[A-Za-z0-9._-]{8,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)


@dataclass(frozen=True)
class NativeEnvFile:
    """A validated native sbxenv.yaml file and its digest."""

    reference: str
    path: Path
    data: dict[str, Any]
    sha256: str
    warnings: tuple[GuardrailFinding, ...] = ()


def _as_mapping(value: Any, where: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise SecurityBlock(f"{where} must be a mapping")
    return value


def _as_list(value: Any, where: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise SecurityBlock(f"{where} must be a list")
    return value


def _collect_env_findings(env: Any, reference: str, findings: list[GuardrailFinding]) -> None:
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


def _collect_port_findings(ports: Any, reference: str, findings: list[GuardrailFinding]) -> None:
    entries = _as_list(ports, "ports")
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise SecurityBlock(f"ports[{index}] must be a mapping")
        sandbox = entry.get("sandbox")
        host = entry.get("host")
        protocol = str(entry.get("protocol", "tcp4")).lower()
        host_ip = entry.get("hostIP")
        if isinstance(sandbox, bool) or not isinstance(sandbox, int) or not 1 <= sandbox <= 65535:
            raise SecurityBlock(f"ports[{index}].sandbox must be an integer port")
        if host is not None and (isinstance(host, bool) or not isinstance(host, int) or not 1 <= host <= 65535):
            raise SecurityBlock(f"ports[{index}].host must be an integer port")
        if protocol not in PORT_PROTOCOLS:
            raise SecurityBlock(f"ports[{index}].protocol is not supported")
        if host_ip is not None and (not isinstance(host_ip, str) or host_ip not in LOOPBACK_HOSTS):
            findings.append(
                GuardrailFinding(
                    "S05",
                    f"ports[{index}].hostIP",
                    "hostIP is not a loopback address; broad port publication is exposed",
                    reference,
                )
            )


def _collect_secrets_findings(secrets: Any, reference: str, findings: list[GuardrailFinding]) -> None:
    entries = _as_mapping(secrets, "secrets")
    for service, entry in entries.items():
        if not isinstance(entry, dict):
            raise SecurityBlock(f"secrets.{service} must be a mapping")
        if "value" in entry:
            findings.append(
                GuardrailFinding(
                    "S06",
                    f"secrets.{service}.value",
                    "literal secret values are exposed in managed files",
                    reference,
                )
            )
        if "command" in entry:
            findings.append(
                GuardrailFinding(
                    "S07",
                    f"secrets.{service}.command",
                    "host command secret sources execute on the host",
                    reference,
                )
            )
        if "ref" not in entry and "value" not in entry and "command" not in entry:
            raise SecurityBlock(f"secrets.{service} must use a native vault ref")
        ref = entry.get("ref")
        if ref is not None:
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


def _collect_sandbox_options_findings(
    options: Any,
    reference: str,
    findings: list[GuardrailFinding],
) -> None:
    values = _as_mapping(options, "sandboxOptions")
    for unsupported in ("template", "profile"):
        if unsupported in values:
            findings.append(
                GuardrailFinding(
                    "S03",
                    f"sandboxOptions.{unsupported}",
                    f"custom {unsupported} is not independently verified by this automation",
                    reference,
                )
            )
    if values.get("gpu") is True:
        findings.append(
            GuardrailFinding("S03", "sandboxOptions.gpu", "GPU passthrough exposes host devices", reference)
        )
    if values.get("display") is True:
        findings.append(
            GuardrailFinding("S03", "sandboxOptions.display", "display passthrough exposes host display", reference)
        )
    usb = values.get("usb")
    if usb not in (None, []):
        findings.append(
            GuardrailFinding("S03", "sandboxOptions.usb", "USB passthrough exposes host devices", reference)
        )
    if values.get("writableEnvFiles") is True:
        findings.append(
            GuardrailFinding(
                "S07",
                "sandboxOptions.writableEnvFiles",
                "writable environment files let the agent change future host-run configuration",
                reference,
            )
        )
    if values.get("skills") not in (None, "off"):
        findings.append(
            GuardrailFinding(
                "S03",
                "sandboxOptions.skills",
                "shared agent skills are exposed to the sandbox",
                reference,
            )
        )
    if values.get("fuse") is True:
        findings.append(
            GuardrailFinding(
                "S03",
                "sandboxOptions.fuse",
                "FUSE access exposes host filesystem capabilities",
                reference,
            )
        )
    if "mounts" in values:
        findings.append(
            GuardrailFinding(
                "S02",
                "sandboxOptions.mounts",
                "kit host mounts are exposed by managed sandbox options",
                reference,
            )
        )


def _collect_registry_findings(registries_value: Any, reference: str, findings: list[GuardrailFinding]) -> None:
    registries = _as_mapping(registries_value, "registries")
    for name, entry in registries.items():
        if not isinstance(entry, dict):
            raise SecurityBlock(f"registries.{name} must be a mapping")
        candidates: list[tuple[str, dict[str, Any]]] = [(f"registries.{name}", entry)]
        for nested in ("secret", "username"):
            value = entry.get(nested)
            if value is not None:
                if not isinstance(value, dict):
                    raise SecurityBlock(f"registries.{name}.{nested} must be a mapping")
                candidates.append((f"registries.{name}.{nested}", value))
        for where, block in candidates:
            if "value" in block:
                findings.append(
                    GuardrailFinding(
                        "S06",
                        f"{where}.value",
                        "literal registry credentials are exposed in managed files",
                        reference,
                    )
                )
            if "command" in block:
                findings.append(
                    GuardrailFinding(
                        "S07",
                        f"{where}.command",
                        "host command registry credential sources execute on the host",
                        reference,
                    )
                )


def validate_native_environment(
    data: Mapping[str, Any],
    reference: str,
    *,
    mode: str = "enforced",
) -> list[GuardrailFinding]:
    """Validate a native environment file and apply mode-sensitive guardrails.

    Structural native requirements are always checked. Host-exposing vendor
    features produce findings that raise in ``enforced`` mode and are returned
    as warnings in ``warn`` mode. ``kits`` is passed through to the native
    validator without repository-specific source restrictions.

    Args:
        data: Parsed native environment mapping.
        reference: Repository-relative layer reference for finding sources.
        mode: Guardrail mode (enforced or warn).

    Returns:
        Accepted warning findings (empty in enforced mode).

    Raises:
        SecurityBlock: Structural validation failed or enforced mode found
            host-exposing features.
        ConfigError: The guardrail mode is invalid.
    """
    mode = validate_mode(mode)
    if data.get("schemaVersion") != "1":
        raise SecurityBlock(f'{reference}: schemaVersion must be the string "1"')
    if data.get("agent") != "opencode":
        raise SecurityBlock(f"{reference}: agent must be opencode in this release")
    name = data.get("name")
    if name is not None and not isinstance(name, str):
        raise SecurityBlock(f"{reference}: name must be a string")

    findings: list[GuardrailFinding] = []
    if "workspace" in data:
        findings.append(
            GuardrailFinding(
                "S02",
                "workspace",
                "a host workspace mount is exposed (mountless is enforced by default)",
                reference,
            )
        )
    if "additionalWorkspaces" in data:
        findings.append(
            GuardrailFinding(
                "S02",
                "additionalWorkspaces",
                "additional workspaces expose host directories to the sandbox",
                reference,
            )
        )
    if "mounts" in data:
        findings.append(
            GuardrailFinding(
                "S02",
                "mounts",
                "kit host mounts are exposed by the managed file",
                reference,
            )
        )
    if "lifecycle" in data:
        findings.append(
            GuardrailFinding(
                "S07",
                "lifecycle",
                "host lifecycle commands execute on the host with operator privileges",
                reference,
            )
        )
    if "mcp" in data:
        findings.append(
            GuardrailFinding(
                "S03",
                "mcp",
                "MCP declarations register host commands or host-global remote servers",
                reference,
            )
        )
    if "bindings" in data:
        findings.append(
            GuardrailFinding(
                "S03",
                "bindings",
                "credential bindings merge global credential injection approvals",
                reference,
            )
        )
    _collect_env_findings(data.get("env"), reference, findings)
    _collect_port_findings(data.get("ports"), reference, findings)
    _collect_secrets_findings(data.get("secrets"), reference, findings)
    _collect_sandbox_options_findings(data.get("sandboxOptions"), reference, findings)
    if "registries" in data:
        _collect_registry_findings(data["registries"], reference, findings)
    return apply_findings(findings, mode)


def load_native_env(
    repo_root: str | Path,
    reference: str,
    *,
    mode: str = "enforced",
    project_root: str | Path | None = None,
) -> NativeEnvFile:
    """Load and validate one native environment file for a guardrail mode."""
    mode = validate_mode(mode)
    path = config.resolve_config_reference(
        repo_root,
        reference,
        project_root=project_root,
        allowed_suffixes=(".yaml", ".yml"),
    )
    data = config.load_yaml(path)
    warnings = validate_native_environment(data, reference, mode=mode)
    return NativeEnvFile(
        reference=reference,
        path=path,
        data=data,
        sha256=config.file_sha256(path),
        warnings=tuple(warnings),
    )


def load_composition(
    repo_root: str | Path,
    project: Mapping[str, Any],
    *,
    project_root: str | Path | None = None,
) -> list[NativeEnvFile]:
    """Load ordered project environment layers using the project guardrail mode."""
    mode = validate_mode(project.get("security", {}).get("mode"), "project.security.mode")
    files = [
        load_native_env(repo_root, reference, mode=mode, project_root=project_root)
        for reference in project["environment"]["files"]
    ]
    names = {env.data.get("name") for env in files if isinstance(env.data.get("name"), str)}
    if any(name != project["name"] for name in names):
        raise SecurityBlock(
            f"native environment name must match the project name; found {sorted(names)} for project {project['name']}"
        )
    return files


def declared_kits(files: Sequence[NativeEnvFile]) -> list[dict[str, Any]]:
    """Return declared native kit entries grouped by ordered environment layer."""
    declarations: list[dict[str, Any]] = []
    for env in files:
        if "kits" in env.data and env.data["kits"] is not None:
            declarations.append(
                {
                    "environment_file": env.reference,
                    "entries": env.data["kits"],
                }
            )
    return declarations


def composition_hashes(files: Sequence[NativeEnvFile]) -> dict[str, str]:
    """Return reference-to-SHA-256 hashes for native environment files."""
    return {env.reference: env.sha256 for env in files}


def plan_environment(
    runner: Runner,
    files: Sequence[NativeEnvFile],
    name: str,
) -> tuple[list[str], str]:
    """Run the read-only native environment plan for explicit files."""
    argv = ["sbx", "env", "plan", "--name", name, *[str(env.path) for env in files]]
    result = runner.run(argv)
    if result.returncode != 0:
        raise RuntimeFailure(f"native environment plan failed ({result.returncode}): {redact_text(result.stderr)}")
    output = redact_text(result.stdout + ("\n" + result.stderr if result.stderr.strip() else ""))
    return argv, output.strip()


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
    ports: tuple[dict[str, Any], ...]
    workspace: Any
    host_mounts: tuple[Any, ...]
    runtime_mounts: tuple[Any, ...]
    effective_working_dir: str
    secrets: tuple[dict[str, Any], ...]
    mcp_servers: tuple[Any, ...]
    network_scope: str
    raw: Mapping[str, Any]


def list_sandboxes(runner: Runner) -> list[dict[str, Any]]:
    """List native sandboxes as parsed JSON records."""
    result = runner.run(["sbx", "ls", "--format", "json"])
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise CapabilityError("could not parse `sbx ls --format json`") from exc
    if not isinstance(payload, list):
        raise CapabilityError("unexpected `sbx ls` response")
    return [item for item in payload if isinstance(item, dict)]


def find_sandbox(runner: Runner, name: str) -> dict[str, Any] | None:
    """Return a named native sandbox record, or None."""
    for item in list_sandboxes(runner):
        if item.get("name") == name:
            return item
    return None


def inspect_sandbox(runner: Runner, name: str) -> SandboxInfo:
    """Inspect a native sandbox and parse its security-relevant fields."""
    result = runner.run(["sbx", "inspect", name, "--json"])
    try:
        raw = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise CapabilityError(f"could not parse `sbx inspect {name} --json`") from exc
    if not isinstance(raw, dict):
        raise CapabilityError("unexpected sandbox inspection response")
    network_policy = raw.get("network_policy") if isinstance(raw.get("network_policy"), dict) else {}
    return SandboxInfo(
        name=str(raw.get("name", name)),
        id=str(raw.get("id", "")),
        agent=str(raw.get("agent", "")),
        state=str(raw.get("state", "")),
        detached=bool(raw.get("detached", False)),
        cpus=int(raw.get("cpus", 0) or 0),
        memory=str(raw.get("memory", "")),
        ports=tuple(raw.get("ports", []) or []),
        workspace=raw.get("workspace"),
        host_mounts=tuple(raw.get("host_mounts", []) or []),
        runtime_mounts=tuple(raw.get("runtime_mounts", []) or []),
        effective_working_dir=str(raw.get("effective_working_dir", "")),
        secrets=tuple(item for item in raw.get("secrets", []) or [] if isinstance(item, dict)),
        mcp_servers=tuple(raw.get("mcp_servers", []) or []),
        network_scope=str(network_policy.get("scope", "")),
        raw=raw,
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
    for port in info.ports:
        if isinstance(port, dict):
            host_ip = port.get("host_ip") or port.get("hostIP")
        elif isinstance(port, str):
            left = port.split("->", 1)[0]
            if left.startswith("["):
                host_ip = left[1 : left.find("]")] if "]" in left else left
            else:
                host_ip = left.rsplit(":", 1)[0] if ":" in left else left
        else:
            raise SecurityBlock(f"sandbox {info.name} has an unrecognized port record: {port!r}")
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
    return apply_findings(findings, mode)


def assert_project_identity(
    info: SandboxInfo,
    project: Mapping[str, Any],
    *,
    expected_id: str | None = None,
    mode: str | None = None,
) -> list[GuardrailFinding]:
    """Assert sandbox identity and return mode-accepted inspection warnings."""
    project_mode = validate_mode(mode if mode is not None else project.get("security", {}).get("mode"))
    if info.name != project["name"]:
        raise ConflictError(f"sandbox name mismatch: {info.name} != {project['name']}")
    if expected_id and info.id != expected_id:
        raise ConflictError(f"sandbox identity changed for {info.name}: {info.id} != receipt {expected_id}")
    if info.agent != "opencode":
        raise SecurityBlock(f"sandbox {info.name} agent is {info.agent!r}, not opencode")
    return assert_mountless(info, mode=project_mode)


def plan_create(
    runner: Runner,
    files: Sequence[NativeEnvFile],
    name: str,
) -> tuple[list[str], str]:
    """Return the native environment plan command and redacted output."""
    return plan_environment(runner, files, name)


def create_environment(
    runner: Runner,
    files: Sequence[NativeEnvFile],
    name: str,
    *,
    confirmed: bool,
    native_plan_approved: bool = False,
    mode: str = "enforced",
) -> list[GuardrailFinding]:
    """Create a reviewed native environment while preserving native approval.

    Refuses an existing same-name sandbox so a mismatched identity is never
    adopted implicitly. Uses explicit native environment files, lets native
    approval handle declared host commands, and inspects the new sandbox for
    configured guardrail findings before returning. It never deletes or
    recreates a failed environment.

    Args:
        runner: Trusted native command runner.
        files: Reviewed native environment layers in order.
        name: Stable project sandbox name.
        confirmed: Automation-level confirmation is present.
        native_plan_approved: Pass native ``--force`` only for a reviewed
            native plan.
        mode: Project guardrail mode (enforced or warn).

    Returns:
        Inspection warnings accepted in ``warn`` mode.

    Raises:
        SecurityBlock: Confirmation is missing or the created sandbox violates
            enforced-mode findings.
        ConflictError: The name already exists or native creation failed.
    """
    mode = validate_mode(mode)
    if not confirmed:
        raise SecurityBlock("explicit confirmation is required before creating a sandbox")
    if find_sandbox(runner, name) is not None:
        raise ConflictError(f"sandbox {name!r} already exists; refusing implicit adoption or replacement")
    argv = [
        "sbx",
        "env",
        "create",
        "--name",
        name,
    ]
    if native_plan_approved:
        # Only after the exact native plan is reviewed and bound to the
        # automation plan hash. This is never a default.
        argv.append("--force")
    argv.extend(str(env.path) for env in files)
    code = runner.run_interactive(argv)
    if code != 0:
        raise ConflictError(f"native environment creation failed with exit status {code}")
    info = inspect_sandbox(runner, name)
    return assert_mountless(info, mode=mode)


def remove_environment(
    runner: Runner,
    files: Sequence[NativeEnvFile],
    name: str,
    *,
    confirmed: bool,
) -> None:
    """Stop and remove a native environment with explicit confirmation."""
    if not confirmed:
        raise SecurityBlock("explicit confirmation is required before removing a sandbox")
    runner.run(["sbx", "stop", name], check=False)
    argv = [
        "sbx",
        "env",
        "rm",
        "--name",
        name,
        *[str(env.path) for env in files],
    ]
    code = runner.run_interactive(argv)
    if code != 0:
        raise ConflictError(f"native environment removal failed with exit status {code}")
    if find_sandbox(runner, name) is not None:
        raise ConflictError(f"sandbox still present after native removal: {name}")
