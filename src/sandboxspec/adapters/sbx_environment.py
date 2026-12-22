"""Native ``sbx env``, ``sbx ls`` and ``sbx inspect`` command adapter.

Safety note: argv is executed as vectors, native creation/removal remains
interactive and workspace/mount assertions are delegated to
:mod:`sandboxspec.domain.environment`.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import cast, override

from sandboxspec.adapters.config_files import file_sha256, load_yaml
from sandboxspec.domain.environment import (
    NativeEnvFile,
    SandboxInfo,
    assert_mountless,
    assert_workspace_contract,
    validate_native_environment,
)
from sandboxspec.domain.errors import (
    CapabilityError,
    ConflictError,
    RuntimeFailure,
    SecurityBlock,
)
from sandboxspec.domain.guardrails import GuardrailFinding, validate_mode
from sandboxspec.domain.operations import (
    CommandFailureMode,
    CommandOptions,
    Confirmation,
    NativePlanApproval,
)
from sandboxspec.domain.project import ProjectSpec
from sandboxspec.domain.secrets import redact_text
from sandboxspec.services.ports import (
    CatalogReferenceResolver,
    CommandRunner,
    EnvironmentCreateRequest,
    EnvironmentRemoveRequest,
    NativeEnvironmentGateway,
)

logger = logging.getLogger(__name__)


def _parse_sandbox_list(stdout: str) -> list[dict[str, object]]:
    try:
        payload: object = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise CapabilityError("could not parse `sbx ls --format json`") from exc
    if not isinstance(payload, list):
        raise CapabilityError("unexpected `sbx ls` response")
    records: list[dict[str, object]] = [
        cast("dict[str, object]", item)
        for item in cast("list[object]", payload)
        if isinstance(item, dict)
    ]
    return records


def _parse_sandbox_info(name: str, raw: Mapping[str, object]) -> SandboxInfo:
    raw_network_policy = raw.get("network_policy")
    network_policy: Mapping[str, object] = (
        cast("Mapping[str, object]", raw_network_policy)
        if isinstance(raw_network_policy, dict)
        else {}
    )
    raw_secrets = cast("list[object]", raw.get("secrets", []) or [])
    return SandboxInfo(
        name=str(raw.get("name", name)),
        id=str(raw.get("id", "")),
        agent=str(raw.get("agent", "")),
        state=str(raw.get("state", "")),
        detached=bool(raw.get("detached", False)),
        cpus=int(cast("int | str", raw.get("cpus", 0) or 0)),
        memory=str(raw.get("memory", "")),
        ports=tuple(cast("list[object]", raw.get("ports", []) or [])),
        workspace=raw.get("workspace"),
        host_mounts=tuple(cast("list[object]", raw.get("host_mounts", []) or [])),
        runtime_mounts=tuple(cast("list[object]", raw.get("runtime_mounts", []) or [])),
        effective_working_dir=str(raw.get("effective_working_dir", "")),
        secrets=tuple(
            cast("Mapping[str, object]", item) for item in raw_secrets if isinstance(item, dict)
        ),
        mcp_servers=tuple(cast("list[object]", raw.get("mcp_servers", []) or [])),
        network_scope=str(network_policy.get("scope", "")),
        raw=raw,
    )


class SbxEnvironmentGateway(NativeEnvironmentGateway):
    """Native environment listing, inspection, lifecycle and loading gateway."""

    def __init__(
        self,
        runner: CommandRunner | None = None,
        catalog: CatalogReferenceResolver | None = None,
    ) -> None:
        """Bind the gateway to a trusted runner and optional reference resolver."""
        self._runner = runner
        self._catalog = catalog

    def _require_runner(self) -> CommandRunner:
        if self._runner is None:
            raise CapabilityError("native environment gateway requires a command runner")
        return self._runner

    def _require_catalog(self) -> CatalogReferenceResolver:
        if self._catalog is None:
            raise CapabilityError("native environment loading requires a catalog resolver")
        return self._catalog

    def list_sandboxes(self) -> list[dict[str, object]]:
        """List native sandboxes as parsed JSON records."""
        result = self._require_runner().run(["sbx", "ls", "--format", "json"])
        return _parse_sandbox_list(result.stdout)

    def find_sandbox(self, name: str) -> dict[str, object] | None:
        """Return a named native sandbox record, or None."""
        for item in self.list_sandboxes():
            if item.get("name") == name:
                return item
        return None

    def inspect_sandbox(self, name: str) -> SandboxInfo:
        """Inspect a native sandbox and parse its security-relevant fields."""
        result = self._require_runner().run(["sbx", "inspect", name, "--json"])
        try:
            raw: object = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise CapabilityError(f"could not parse `sbx inspect {name} --json`") from exc
        if not isinstance(raw, dict):
            raise CapabilityError("unexpected sandbox inspection response")
        return _parse_sandbox_info(name, cast("dict[str, object]", raw))

    def plan_environment(
        self,
        files: Sequence[NativeEnvFile],
        name: str,
    ) -> tuple[list[str], str]:
        """Run the read-only native environment plan for explicit files."""
        argv = ["sbx", "env", "plan", "--name", name, *[str(env.path) for env in files]]
        logger.info("planning native environment: name=%s files=%d", name, len(files))
        result = self._require_runner().run(argv)
        if result.returncode != 0:
            raise RuntimeFailure(
                f"native environment plan failed ({result.returncode}): "
                f"{redact_text(result.stderr)}"
            )
        stderr_suffix = "\n" + result.stderr if result.stderr.strip() else ""
        output = redact_text(result.stdout + stderr_suffix)
        return argv, output.strip()

    def plan_create(
        self,
        files: Sequence[NativeEnvFile],
        name: str,
    ) -> tuple[list[str], str]:
        """Return the native environment plan command and redacted output."""
        return self.plan_environment(files, name)

    @override
    def create_environment(
        self,
        request: EnvironmentCreateRequest,
    ) -> list[GuardrailFinding]:
        """Create a reviewed native environment while preserving native approval.

        Refuses an existing same-name sandbox so a mismatched identity is never
        adopted implicitly. Uses explicit native environment files, lets native
        approval handle declared host commands, and inspects the new sandbox for
        the reviewed workspace contract and configured guardrail findings before
        returning. It never deletes or recreates a failed environment.

        Args:
            request: Reviewed files, name, confirmation, native plan approval,
                guardrail mode and optional workspace contract.

        Returns:
            Inspection warnings accepted in ``warn`` mode.

        Raises:
            SecurityBlock: Confirmation is missing, the workspace observation does
                not match the contract, or enforced-mode findings exist.
            ConflictError: The name already exists or native creation failed.
        """
        mode = validate_mode(request.mode)
        if request.confirmation is not Confirmation.CONFIRMED:
            raise SecurityBlock("explicit confirmation is required before creating a sandbox")
        name = request.name
        if self.find_sandbox(name) is not None:
            raise ConflictError(
                f"sandbox {name!r} already exists; refusing implicit adoption or replacement"
            )
        argv = ["sbx", "env", "create", "--name", name]
        if request.native_plan is NativePlanApproval.APPROVED:
            # Only after the exact native plan is reviewed and bound to the
            # automation plan hash. This is never a default.
            argv.append("--force")
        argv.extend(str(env.path) for env in request.files)
        code = self._require_runner().run_interactive(argv)
        if code != 0:
            raise ConflictError(f"native environment creation failed with exit status {code}")
        logger.info("created native environment: name=%s", name)
        info = self.inspect_sandbox(name)
        if request.workspace is None:
            return assert_mountless(info, mode=mode)
        return assert_workspace_contract(info, request.workspace, mode=mode)

    @override
    def remove_environment(self, request: EnvironmentRemoveRequest) -> None:
        """Stop and remove a native environment with explicit confirmation.

        Args:
            request: Reviewed files, name and confirmation at the boundary.

        Raises:
            SecurityBlock: Confirmation is missing.
            ConflictError: Native removal failed or the sandbox remains present.
        """
        if request.confirmation is not Confirmation.CONFIRMED:
            raise SecurityBlock("explicit confirmation is required before removing a sandbox")
        name = request.name
        runner = self._require_runner()
        runner.run(
            ["sbx", "stop", name],
            options=CommandOptions(failure_mode=CommandFailureMode.RETURN),
        )
        argv = [
            "sbx",
            "env",
            "rm",
            "--name",
            name,
            *[str(env.path) for env in request.files],
        ]
        code = runner.run_interactive(argv)
        if code != 0:
            raise ConflictError(f"native environment removal failed with exit status {code}")
        if self.find_sandbox(name) is not None:
            raise ConflictError(f"sandbox still present after native removal: {name}")
        logger.info("removed native environment: name=%s", name)

    def load_native_env(
        self,
        reference: str,
        *,
        mode: str = "enforced",
        project_root: str | Path | None = None,
        host_root: str | Path | None = None,
    ) -> NativeEnvFile:
        """Load and validate one native environment file for a guardrail mode."""
        mode = validate_mode(mode)
        path = self._require_catalog().resolve_reference(
            reference,
            project_root=project_root,
            allowed_suffixes=(".yaml", ".yml"),
        )
        data = load_yaml(path)
        warnings = validate_native_environment(
            data,
            reference,
            mode=mode,
            host_root=host_root,
            env_path=path,
        )
        return NativeEnvFile(
            reference=reference,
            path=path,
            data=data,
            sha256=file_sha256(path),
            warnings=tuple(warnings),
        )

    def load_composition(
        self,
        project: ProjectSpec,
        *,
        project_root: str | Path | None = None,
    ) -> list[NativeEnvFile]:
        """Load ordered project environment layers using the project workspace contract."""
        mode = validate_mode(project.security.mode, "project.security.mode")
        host_root: Path | None = None
        if project.workspace.mount == "host":
            if project_root is None:
                raise SecurityBlock(
                    "host-mounted workspace requires project-owned .sandbox configuration"
                )
            expected_root = Path(project_root).resolve()
            host_root = Path(project.workspace.directory).resolve()
            if host_root != expected_root:
                raise SecurityBlock(
                    f"host-mounted workspace directory {host_root} does not match the "
                    f"project root {expected_root}"
                )
        files = [
            self.load_native_env(
                reference,
                mode=mode,
                project_root=project_root,
                host_root=host_root,
            )
            for reference in project.environment.files
        ]
        names = {env_name for env in files if isinstance(env_name := env.data.get("name"), str)}
        if any(name != project.name for name in names):
            raise SecurityBlock(
                f"native environment name must match the project name; found {sorted(names)} "
                f"for project {project.name}"
            )
        if host_root is not None and not any("workspace" in env.data for env in files):
            raise SecurityBlock(
                "host-mounted workspace contract requires a native `workspace` declaration "
                "resolving to the project root"
            )
        return files
