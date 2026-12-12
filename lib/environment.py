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


def _validate_env_values(env: Any) -> None:
    values = _as_mapping(env, "env")
    for key, value in values.items():
        if not isinstance(value, str):
            raise SecurityBlock(f"native environment value for {key!r} must be a string")
        if SECRET_LIKE_RE.search(value):
            raise SecurityBlock(f"native environment value for {key!r} looks like a credential")


def _validate_ports(ports: Any) -> None:
    entries = _as_list(ports, "ports")
    seen: set[tuple[int, str]] = set()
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
            raise SecurityBlock(f"ports[{index}].hostIP must be a loopback address; broad publication is forbidden")
        key = (sandbox, protocol)
        if key in seen:
            raise SecurityBlock(f"duplicate port mapping for sandbox port {sandbox}/{protocol}")
        seen.add(key)


def _validate_secrets(secrets: Any) -> None:
    entries = _as_mapping(secrets, "secrets")
    for service, entry in entries.items():
        if not isinstance(entry, dict):
            raise SecurityBlock(f"secrets.{service} must be a mapping")
        if "value" in entry:
            raise SecurityBlock(f"literal secret values are forbidden in managed files: secrets.{service}")
        if "command" in entry:
            raise SecurityBlock(f"host command secret sources are forbidden in managed files: secrets.{service}")
        if "ref" not in entry:
            raise SecurityBlock(f"secrets.{service} must use a native vault ref")
        ref = entry.get("ref")
        if not isinstance(ref, str) or not ref.startswith(("op://", "awssm://")):
            raise SecurityBlock(f"secrets.{service}.ref must be a supported vault reference")


def _validate_sandbox_options(options: Any) -> None:
    values = _as_mapping(options, "sandboxOptions")
    for forbidden in ("template", "profile"):
        if forbidden in values:
            raise SecurityBlock(
                f"sandboxOptions.{forbidden} is not allowed in managed files in v1; "
                "review it explicitly outside the managed composition"
            )
    if values.get("gpu") is True:
        raise SecurityBlock("GPU passthrough is forbidden")
    if values.get("display") is True:
        raise SecurityBlock("display passthrough is forbidden")
    usb = values.get("usb")
    if usb not in (None, []):
        raise SecurityBlock("USB passthrough is forbidden")
    if values.get("writableEnvFiles") is True:
        raise SecurityBlock("writable environment files are forbidden")
    if values.get("skills") not in (None, "off"):
        raise SecurityBlock("shared agent skills must be off in managed sandbox options")
    if values.get("fuse") is True:
        raise SecurityBlock("FUSE access must be disabled in managed sandbox options")
    if "mounts" in values:
        raise SecurityBlock("kit host mounts are forbidden in managed sandbox options")


def validate_native_environment(data: Mapping[str, Any], reference: str) -> None:
    """Reject unsafe fields in a native environment file."""
    if data.get("schemaVersion") != "1":
        raise SecurityBlock(f'{reference}: schemaVersion must be the string "1"')
    if data.get("agent") != "opencode":
        raise SecurityBlock(f"{reference}: agent must be opencode in this release")
    if "workspace" in data:
        raise SecurityBlock(f"{reference}: a workspace mount is forbidden (mountless only)")
    if "additionalWorkspaces" in data:
        raise SecurityBlock(f"{reference}: additional workspaces are forbidden")
    if "mounts" in data:
        raise SecurityBlock(f"{reference}: kit host mounts are forbidden")
    if "lifecycle" in data:
        raise SecurityBlock(f"{reference}: host lifecycle commands are forbidden in v1")
    if "mcp" in data:
        raise SecurityBlock(f"{reference}: MCP declarations are forbidden in v1; remote registrations are host-global")
    if "bindings" in data:
        raise SecurityBlock(f"{reference}: credential bindings are host-global and forbidden in managed files")
    if "kits" in data:
        raise SecurityBlock(
            f"{reference}: explicit kit additions require separate security review and are forbidden in v1"
        )
    _validate_env_values(data.get("env"))
    _validate_ports(data.get("ports"))
    _validate_secrets(data.get("secrets"))
    _validate_sandbox_options(data.get("sandboxOptions"))
    if "registries" in data:
        registries = _as_mapping(data["registries"], "registries")
        for name, entry in registries.items():
            if not isinstance(entry, dict) or "ref" not in entry:
                raise SecurityBlock(f"registries.{name} must use a native ref; literal/command sources are forbidden")
            if "value" in entry or "command" in entry:
                raise SecurityBlock(f"registries.{name} uses a forbidden credential source")
    name = data.get("name")
    if name is not None and not isinstance(name, str):
        raise SecurityBlock(f"{reference}: name must be a string")


def load_native_env(repo_root: str | Path, reference: str) -> NativeEnvFile:
    """Load and validate one native environment file."""
    path = config.resolve_repo_path(repo_root, reference, allowed_suffixes=(".yaml", ".yml"))
    data = config.load_yaml(path)
    validate_native_environment(data, reference)
    return NativeEnvFile(
        reference=reference,
        path=path,
        data=data,
        sha256=config.file_sha256(path),
    )


def load_composition(
    repo_root: str | Path,
    project: Mapping[str, Any],
) -> list[NativeEnvFile]:
    """Load ordered project environment layers and check identity and ports."""
    files = [load_native_env(repo_root, reference) for reference in project["environment"]["files"]]
    names = {env.data.get("name") for env in files if isinstance(env.data.get("name"), str)}
    if any(name != project["name"] for name in names):
        raise SecurityBlock(
            f"native environment name must match the project name; found {sorted(names)} for project {project['name']}"
        )
    all_ports: dict[tuple[int, str], str] = {}
    for env in files:
        for _index, port in enumerate(env.data.get("ports", []) or []):
            key = (port["sandbox"], str(port.get("protocol", "tcp4")).lower())
            if key in all_ports:
                raise SecurityBlock(f"port collision across environment layers: {key} in {env.reference}")
            all_ports[key] = env.reference
    return files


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


def assert_mountless(info: SandboxInfo) -> None:
    """Assert that a sandbox is mountless with loopback-only ports."""
    if info.agent != "opencode":
        raise SecurityBlock(f"sandbox {info.name} is not an opencode sandbox")
    if info.workspace not in (None, "", {}):
        raise SecurityBlock(f"sandbox {info.name} has a host workspace mount: {info.workspace!r}")
    if info.host_mounts:
        raise SecurityBlock(f"sandbox {info.name} has host mounts: {info.host_mounts!r}")
    if info.runtime_mounts:
        raise SecurityBlock(f"sandbox {info.name} has runtime mounts: {info.runtime_mounts!r}")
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
            raise SecurityBlock(f"sandbox {info.name} publishes a port on a non-loopback address: {host_ip}")
    if info.mcp_servers:
        raise SecurityBlock(f"sandbox {info.name} has MCP registrations; review and remove before managed activation")


def assert_project_identity(
    info: SandboxInfo,
    project: Mapping[str, Any],
    *,
    expected_id: str | None = None,
) -> None:
    """Assert sandbox name, agent, mounts and receipt identity."""
    if info.name != project["name"]:
        raise ConflictError(f"sandbox name mismatch: {info.name} != {project['name']}")
    if expected_id and info.id != expected_id:
        raise ConflictError(f"sandbox identity changed for {info.name}: {info.id} != receipt {expected_id}")
    if info.agent != "opencode":
        raise SecurityBlock(f"sandbox {info.name} agent is {info.agent!r}, not opencode")
    assert_mountless(info)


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
) -> None:
    """Create a reviewed native environment while preserving native approval.

    Refuses an existing same-name sandbox so a mismatched identity is never
    adopted implicitly. Uses explicit native environment files, skips host
    commands, and inspects the new sandbox for mountless identity before
    returning. It never deletes or recreates a failed environment.

    Args:
        runner: Trusted native command runner.
        files: Reviewed native environment layers in order.
        name: Stable project sandbox name.
        confirmed: Automation-level confirmation is present.
        native_plan_approved: Pass native ``--force`` only for a reviewed
            native plan.

    Raises:
        SecurityBlock: Confirmation is missing or the created sandbox is unsafe.
        ConflictError: The name already exists or native creation failed.
    """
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
        "--skip-host-commands",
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
    assert_mountless(info)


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
