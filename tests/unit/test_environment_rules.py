"""Focused tests for the environment domain, native adapter and compatibility shim."""

from __future__ import annotations

import ast
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.domain import environment as domain_environment
from sandboxspec.domain.environment import (
    LOOPBACK_HOSTS,
    MAX_PORT,
    MIN_PORT,
    PORT_PROTOCOLS,
    SECRET_LIKE_RE,
    NativeEnvFile,
    SandboxInfo,
    assert_mountless,
    assert_project_identity,
    assert_workspace_contract,
    collect_variables,
    declared_kits,
    validate_native_environment,
)
from sandboxspec.domain.errors import (
    CapabilityError,
    ConfigError,
    ConflictError,
    RuntimeFailure,
    SecurityBlock,
)
from sandboxspec.domain.operations import (
    CommandFailureMode,
    CommandOptions,
    Confirmation,
    NativePlanApproval,
    ReferenceExistence,
)
from sandboxspec.domain.project import WorkspaceContract, WorkspaceGitSpec
from sandboxspec.services.ports import (
    CatalogReferenceResolver,
    EnvironmentCreateRequest,
    EnvironmentRemoveRequest,
    NativeEnvironmentGateway,
)
from tests.fake_runner import FakeRunner, inspect_payload, result, sandbox_list
from tests.support import load_composition, load_native_env, plan_environment, repository

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_NON_LOOPBACK = "192.0.2.1"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            if node.module == "sandboxspec":
                modules.update(f"sandboxspec.{alias.name}" for alias in node.names)
            else:
                modules.add(node.module)
    return modules


def _env_file(tmp_path: Path, reference: str = "layer.sbxenv.yaml") -> NativeEnvFile:
    return NativeEnvFile(
        reference=reference,
        path=tmp_path / "layer.sbxenv.yaml",
        data={"schemaVersion": "1", "agent": "opencode"},
        sha256="0" * 64,
    )


def _info(**overrides: Any) -> SandboxInfo:
    values: dict[str, Any] = {
        "name": "demo-api",
        "id": "sandbox-id-123",
        "agent": "opencode",
        "state": "running",
        "detached": True,
        "cpus": 4,
        "memory": "8g",
        "ports": (),
        "workspace": None,
        "host_mounts": (),
        "runtime_mounts": (),
        "effective_working_dir": "/home/agent/workspace",
        "secrets": (),
        "mcp_servers": (),
        "network_scope": "sandbox",
        "raw": {},
    }
    values.update(overrides)
    return SandboxInfo(**values)


def test_domain_environment_is_pure_and_adapter_avoids_config_and_shim() -> None:
    domain_imports = _imports(_ROOT / "domain" / "environment.py")
    sandbox_imports = {module for module in domain_imports if module.startswith("sandboxspec.")}
    assert sandbox_imports
    assert all(module.startswith("sandboxspec.domain") for module in sandbox_imports)
    assert "sandboxspec.config" not in domain_imports
    assert "sandboxspec.adapters" not in domain_imports
    assert "sandboxspec.services" not in domain_imports
    forbidden = {
        "os",
        "shutil",
        "subprocess",
        "yaml",
        "json",
        "logging",
        "socket",
        "http",
        "urllib",
    }
    external = domain_imports - sandbox_imports
    assert all(module.split(".", 1)[0] in sys.stdlib_module_names for module in external)
    assert not {module for module in external if module.split(".", 1)[0] in forbidden}

    adapter_imports = _imports(_ROOT / "adapters" / "sbx_environment.py")
    adapter_sandbox_imports = {
        module for module in adapter_imports if module.startswith("sandboxspec.")
    }
    assert adapter_sandbox_imports <= {
        "sandboxspec.adapters.config_files",
        "sandboxspec.domain.environment",
        "sandboxspec.domain.errors",
        "sandboxspec.domain.guardrails",
        "sandboxspec.domain.operations",
        "sandboxspec.domain.project",
        "sandboxspec.domain.secrets",
        "sandboxspec.services.ports",
    }
    assert "sandboxspec.config" not in adapter_imports
    assert "sandboxspec.environment" not in adapter_imports


def test_ports_are_runtime_checkable_and_structural() -> None:
    class Resolver:
        def resolve_reference(
            self,
            reference: str,
            *,
            project_root: str | Path | None = None,
            existence: object = ReferenceExistence.REQUIRED,
            allowed_suffixes: tuple[str, ...] | None = None,
        ) -> Path:
            return Path(reference)

    assert isinstance(Resolver(), CatalogReferenceResolver)
    assert isinstance(repository(Path()), CatalogReferenceResolver)
    assert isinstance(SbxEnvironmentGateway(FakeRunner()), NativeEnvironmentGateway)
    assert isinstance(SbxEnvironmentGateway(), NativeEnvironmentGateway)


def test_domain_models_constants_and_frozenness(tmp_path: Path) -> None:
    assert {"127.0.0.1", "::1", "localhost"} == LOOPBACK_HOSTS
    assert {"tcp", "tcp4", "tcp6", "udp", "udp4", "udp6"} == PORT_PROTOCOLS
    assert (MIN_PORT, MAX_PORT) == (1, 65535)
    assert SECRET_LIKE_RE.search("sk-abcdefghijklmnopqrstuvwxyz")
    env_file = _env_file(tmp_path)
    info = _info()
    with pytest.raises(dataclasses.FrozenInstanceError):
        env_file.sha256 = "1" * 64
    with pytest.raises(dataclasses.FrozenInstanceError):
        info.name = "other"


def test_validate_native_environment_preserves_finding_order_and_messages() -> None:
    data = {
        "schemaVersion": "1",
        "agent": "opencode",
        "workspace": ".",
        "additionalWorkspaces": [{"path": "./shared"}],
        "mounts": {"/home/agent/history": "./history"},
        "lifecycle": {"initialize": [{"command": "true"}]},
        "mcp": {"servers": []},
        "bindings": {"github": {"apiKey": {"domains": ["api.github.com"]}}},
        "env": {"API_KEY": "sk-abcdefghijklmnopqrstuvwxyz"},
        "ports": [{"sandbox": 80, "hostIP": _NON_LOOPBACK}],
        "secrets": {"openai": {"value": "literal", "command": "cat key"}},
        "sandboxOptions": {
            "template": "custom",
            "profile": "corp",
            "gpu": True,
            "display": True,
            "usb": ["0:1"],
            "writableEnvFiles": True,
            "skills": "readwrite",
            "fuse": True,
            "mounts": {"/history": "./history"},
        },
        "registries": {
            "ghcr.io": {
                "value": "literal",
                "command": "gh auth token",
                "secret": {"value": "nested"},
                "username": {"command": "op read"},
            }
        },
    }
    findings = validate_native_environment(data, "layer.sbxenv.yaml", mode="warn")
    assert [(finding.code, finding.field) for finding in findings] == [
        ("S02", "workspace"),
        ("S02", "additionalWorkspaces"),
        ("S02", "mounts"),
        ("S07", "lifecycle"),
        ("S03", "mcp"),
        ("S03", "bindings"),
        ("S06", "env.API_KEY"),
        ("S05", "ports[0].hostIP"),
        ("S06", "secrets.openai.value"),
        ("S07", "secrets.openai.command"),
        ("S03", "sandboxOptions.template"),
        ("S03", "sandboxOptions.profile"),
        ("S03", "sandboxOptions.gpu"),
        ("S03", "sandboxOptions.display"),
        ("S03", "sandboxOptions.usb"),
        ("S07", "sandboxOptions.writableEnvFiles"),
        ("S03", "sandboxOptions.skills"),
        ("S03", "sandboxOptions.fuse"),
        ("S02", "sandboxOptions.mounts"),
        ("S06", "registries.ghcr.io.value"),
        ("S07", "registries.ghcr.io.command"),
        ("S06", "registries.ghcr.io.secret.value"),
        ("S07", "registries.ghcr.io.username.command"),
    ]
    assert all(finding.source == "layer.sbxenv.yaml" for finding in findings)
    assert findings[0].message == (
        "a host workspace mount is exposed (mountless is enforced by default)"
    )
    assert findings[12].message == "GPU passthrough exposes host devices"
    with pytest.raises(SecurityBlock, match="guardrail findings in enforced mode"):
        validate_native_environment(data, "layer.sbxenv.yaml")


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"schemaVersion": 1, "agent": "opencode"}, 'schemaVersion must be the string "1"'),
        ({"schemaVersion": "1", "agent": "claude"}, "agent must be opencode in this release"),
        ({"schemaVersion": "1", "agent": "opencode", "name": 1}, "name must be a string"),
        (
            {"schemaVersion": "1", "agent": "opencode", "env": {"KEY": 1}},
            "native environment value for KEY must be a string",
        ),
        (
            {"schemaVersion": "1", "agent": "opencode", "ports": [{"sandbox": True}]},
            "ports[0].sandbox must be an integer port",
        ),
        (
            {"schemaVersion": "1", "agent": "opencode", "ports": [{"sandbox": 1, "host": 0}]},
            "ports[0].host must be an integer port",
        ),
        (
            {
                "schemaVersion": "1",
                "agent": "opencode",
                "ports": [{"sandbox": 1, "protocol": "sctp"}],
            },
            "ports[0].protocol is not supported",
        ),
        (
            {"schemaVersion": "1", "agent": "opencode", "secrets": {"s": {}}},
            "secrets.s must use a native vault ref",
        ),
        (
            {"schemaVersion": "1", "agent": "opencode", "secrets": {"s": {"ref": 1}}},
            "secrets.s.ref must be a string",
        ),
    ],
)
def test_validate_native_environment_structural_errors_are_exact(
    data: dict[str, Any], message: str
) -> None:
    with pytest.raises(SecurityBlock, match=re.escape(message)):
        validate_native_environment(data, "layer.sbxenv.yaml")


def test_validate_native_environment_mode_and_host_contract_errors(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match=r"security\.mode must be one of: enforced, warn"):
        validate_native_environment(
            {"schemaVersion": "1", "agent": "opencode"}, "layer.sbxenv.yaml", mode="bogus"
        )
    project = tmp_path / "project"
    project.mkdir()
    env_path = project / ".sandbox" / "project.sbxenv.yaml"
    data = {
        "schemaVersion": "1",
        "agent": "opencode",
        "workspace": {"path": ".", "extra": True},
    }
    with pytest.raises(SecurityBlock, match="unsupported workspace fields under host contract"):
        validate_native_environment(data, "layer", host_root=project, env_path=env_path)
    data["workspace"] = {"path": "../other"}
    with pytest.raises(
        SecurityBlock, match="host-mounted workspace must resolve to the project root"
    ):
        validate_native_environment(data, "layer", host_root=project, env_path=env_path)
    data["workspace"] = {"path": "..", "clone": True}
    with pytest.raises(SecurityBlock, match="clone mode is not a host mount"):
        validate_native_environment(data, "layer", host_root=project, env_path=env_path)
    data["workspace"] = ".."
    assert validate_native_environment(data, "layer", host_root=project, env_path=env_path) == []
    data["workspace"] = "../other"
    with pytest.raises(SecurityBlock, match="cannot resolve a relative workspace path"):
        validate_native_environment(data, "layer", host_root=project, env_path=None)


def test_collect_variables_kits_hashes_and_exact_errors(tmp_path: Path) -> None:
    first = NativeEnvFile(
        reference="first.sbxenv.yaml",
        path=tmp_path / "first.sbxenv.yaml",
        data={"env": {"A": "1", "B": "2"}, "kits": ["first"]},
        sha256="a" * 64,
    )
    second = NativeEnvFile(
        reference="second.sbxenv.yaml",
        path=tmp_path / "second.sbxenv.yaml",
        data={"env": {"B": "3"}, "kits": None},
        sha256="b" * 64,
    )
    assert collect_variables([first, second]) == {"A": "1", "B": "3"}
    assert declared_kits([first, second]) == [
        {"environment_file": "first.sbxenv.yaml", "entries": ["first"]}
    ]
    assert domain_environment.composition_hashes([first, second]) == {
        "first.sbxenv.yaml": "a" * 64,
        "second.sbxenv.yaml": "b" * 64,
    }
    bad_env = dataclasses.replace(first, data={"env": ["not-a-mapping"]})
    with pytest.raises(ConfigError, match=r"first\.sbxenv\.yaml: env must be a mapping"):
        collect_variables([bad_env])
    bad_key = dataclasses.replace(first, data={"env": {"SANDBOXSPEC_LOCAL_ENDPOINT": "x"}})
    with pytest.raises(
        ConfigError,
        match=r"first\.sbxenv\.yaml: env\.SANDBOXSPEC_LOCAL_ENDPOINT is a reserved "
        r"variable name",
    ):
        collect_variables([bad_key])


def test_assert_mountless_and_host_workspace_contract_findings(tmp_path: Path) -> None:
    info = _info(
        workspace="/host/project",
        host_mounts=("/host",),
        runtime_mounts=("/run",),
        ports=("0.0.0.0:8080->8080/tcp4", {"host_ip": "127.0.0.1"}),
        mcp_servers=("server",),
    )
    findings = assert_mountless(info, mode="warn")
    assert [finding.field for finding in findings] == [
        "workspace",
        "host_mounts",
        "runtime_mounts",
        "ports",
        "mcp_servers",
    ]
    assert [finding.code for finding in findings] == ["S02", "S02", "S02", "S05", "S03"]
    assert "non-loopback" in findings[3].message
    with pytest.raises(SecurityBlock, match="guardrail findings in enforced mode"):
        assert_mountless(info)
    with pytest.raises(SecurityBlock, match="is not an opencode sandbox"):
        assert_mountless(_info(agent="claude"))

    project_root = (tmp_path / "project").resolve()
    project_root.mkdir()
    contract = WorkspaceContract(
        mount="host", directory=str(project_root), git=WorkspaceGitSpec(mode="existing")
    )
    matching = _info(
        workspace=str(project_root),
        effective_working_dir=str(project_root),
        host_mounts=({"source": str(project_root)},),
    )
    assert assert_workspace_contract(matching, contract) == []
    with pytest.raises(SecurityBlock, match="is mountless"):
        assert_workspace_contract(_info(), contract, mode="warn")
    with pytest.raises(SecurityBlock, match="unrecognized port record"):
        assert_mountless(_info(ports=(123,)), mode="warn")


def test_assert_project_identity_exact_errors(repo_root: Path) -> None:
    project = repository(repo_root).project("demo-api")
    with pytest.raises(ConflictError, match="sandbox name mismatch"):
        assert_project_identity(_info(name="other"), project)
    with pytest.raises(ConflictError, match="sandbox identity changed"):
        assert_project_identity(_info(), project, expected_id="old-id")
    with pytest.raises(SecurityBlock, match="agent is 'claude', not opencode"):
        assert_project_identity(_info(agent="claude"), project)
    warnings = assert_project_identity(
        _info(ports=("0.0.0.0:8080->8080/tcp4",)), project, mode="warn"
    )
    assert [finding.code for finding in warnings] == ["S05"]


class _RecordingResolver:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.calls: list[tuple[str, Any, bool, tuple[str, ...] | None]] = []

    def resolve_reference(
        self,
        reference: str,
        *,
        project_root: str | Path | None = None,
        must_exist: bool = True,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> Path:
        self.calls.append((reference, project_root, must_exist, allowed_suffixes))
        return self.path


def test_adapter_load_native_env_uses_resolver_and_domain_validation(tmp_path: Path) -> None:
    path = tmp_path / "layer.sbxenv.yaml"
    path.write_text(
        'schemaVersion: "1"\nagent: opencode\nenv:\n  API_KEY: "sk-abcdefghijklmnopqrstuvwxyz"\n',
        encoding="utf-8",
    )
    resolver = _RecordingResolver(path)
    gateway = SbxEnvironmentGateway(catalog=resolver)
    loaded = gateway.load_native_env(
        "custom/layer.sbxenv.yaml", mode="warn", project_root=tmp_path, host_root=None
    )
    assert resolver.calls == [("custom/layer.sbxenv.yaml", tmp_path, True, (".yaml", ".yml"))]
    assert loaded.reference == "custom/layer.sbxenv.yaml"
    assert loaded.path == path
    assert len(loaded.sha256) == 64
    assert [finding.code for finding in loaded.warnings] == ["S06"]

    with pytest.raises(ConfigError, match=r"security\.mode must be one of"):
        gateway.load_native_env("custom/layer.sbxenv.yaml", mode="bogus")
    assert len(resolver.calls) == 1


def test_adapter_load_composition_matches_composition_helper(repo_root: Path) -> None:
    project = repository(repo_root).project("demo-api")
    gateway = SbxEnvironmentGateway(catalog=repository(repo_root))
    gateway_files = gateway.load_composition(project)
    helper_files = load_composition(repo_root, project)
    assert [env.reference for env in gateway_files] == [env.reference for env in helper_files]
    assert [env.sha256 for env in gateway_files] == [env.sha256 for env in helper_files]
    assert all(env.warnings == () for env in gateway_files)
    with pytest.raises(CapabilityError, match="requires a catalog resolver"):
        SbxEnvironmentGateway().load_composition(project)


def test_adapter_list_find_and_inspect_json_parsing() -> None:
    runner = FakeRunner(
        lambda argv, _kwargs: result(
            argv,
            stdout=json.dumps(
                [
                    *sandbox_list("demo-api"),
                    "not-an-object",
                    {"name": "other", "id": "other-id"},
                ]
            ),
        )
    )
    gateway = SbxEnvironmentGateway(runner)
    assert [item["name"] for item in gateway.list_sandboxes()] == ["demo-api", "other"]
    assert gateway.find_sandbox("demo-api") == sandbox_list("demo-api")[0]
    assert gateway.find_sandbox("missing") is None

    inspect_runner = FakeRunner(
        lambda argv, _kwargs: result(
            argv,
            stdout=json.dumps(
                inspect_payload(
                    cpus="4",
                    ports=["127.0.0.1:8080->8080/tcp4", {"host_ip": _NON_LOOPBACK}],
                    secrets=[{"name": "A"}, "bad"],
                    workspace={"path": "/host/project"},
                    network_policy={"scope": "sandbox"},
                )
            ),
        )
    )
    info = SbxEnvironmentGateway(inspect_runner).inspect_sandbox("demo-api")
    assert info.name == "demo-api"
    assert info.cpus == 4
    assert info.ports == ("127.0.0.1:8080->8080/tcp4", {"host_ip": _NON_LOOPBACK})
    assert info.secrets == ({"name": "A"},)
    assert info.workspace == {"path": "/host/project"}
    assert info.network_scope == "sandbox"
    assert info.raw == inspect_payload(
        cpus="4",
        ports=["127.0.0.1:8080->8080/tcp4", {"host_ip": _NON_LOOPBACK}],
        secrets=[{"name": "A"}, "bad"],
        workspace={"path": "/host/project"},
    )


def _invoke_gateway_parse(gateway: SbxEnvironmentGateway, command: str) -> object:
    if command == "ls":
        return gateway.list_sandboxes()
    return gateway.inspect_sandbox("demo-api")


@pytest.mark.parametrize(
    ("command", "stdout", "message"),
    [
        ("ls", "not-json", "could not parse `sbx ls --format json`"),
        ("ls", "{}", "unexpected `sbx ls` response"),
        ("inspect", "not-json", "could not parse `sbx inspect demo-api --json`"),
        ("inspect", "[]", "unexpected sandbox inspection response"),
    ],
)
def test_adapter_json_errors_are_exact(command: str, stdout: str, message: str) -> None:
    gateway = SbxEnvironmentGateway(FakeRunner(lambda argv, _kwargs: result(argv, stdout=stdout)))
    with pytest.raises(CapabilityError, match=re.escape(message)):
        _invoke_gateway_parse(gateway, command)


def test_adapter_plan_environment_and_errors(tmp_path: Path) -> None:
    files = [_env_file(tmp_path)]
    plan_runner = FakeRunner(
        lambda argv, _kwargs: result(argv, stdout="native plan", stderr="note")
    )
    gateway = SbxEnvironmentGateway(plan_runner)
    argv, output = gateway.plan_environment(files, "demo-api")
    expected = ["sbx", "env", "plan", "--name", "demo-api", str(tmp_path / "layer.sbxenv.yaml")]
    assert argv == expected
    assert output == "native plan\nnote"
    assert gateway.plan_create(files, "demo-api") == (argv, "native plan\nnote")
    failed_plan = SbxEnvironmentGateway(
        FakeRunner(lambda argv, _kwargs: result(argv, code=1, stderr="native plan failed"))
    )
    with pytest.raises(RuntimeFailure, match=r"native environment plan failed \(1\): native plan"):
        failed_plan.plan_environment(files, "demo-api")


def test_adapter_create_environment_preserves_argv_and_errors(tmp_path: Path) -> None:
    files = [_env_file(tmp_path)]
    gateway = SbxEnvironmentGateway(FakeRunner())
    with pytest.raises(SecurityBlock, match="explicit confirmation is required before creating"):
        gateway.create_environment(
            EnvironmentCreateRequest(
                files=files,
                name="demo-api",
                confirmation=Confirmation.UNCONFIRMED,
            )
        )
    with pytest.raises(ConfigError, match=r"security\.mode must be one of"):
        gateway.create_environment(
            EnvironmentCreateRequest(
                files=files,
                name="demo-api",
                confirmation=Confirmation.UNCONFIRMED,
                mode="bogus",
            )
        )

    handler_calls: list[tuple[list[str], dict[str, Any]]] = []

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        handler_calls.append((list(argv), dict(kwargs)))
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        if argv[:2] == ["sbx", "inspect"]:
            return result(argv, stdout=json.dumps(inspect_payload("demo-api")))
        return result(argv)

    create_runner = FakeRunner(handler)
    created = SbxEnvironmentGateway(create_runner).create_environment(
        EnvironmentCreateRequest(
            files=files,
            name="demo-api",
            confirmation=Confirmation.CONFIRMED,
            native_plan=NativePlanApproval.APPROVED,
        )
    )
    assert created == []
    create_call = next(call for call in create_runner.calls if call[:3] == ["sbx", "env", "create"])
    assert create_call == [
        "sbx",
        "env",
        "create",
        "--name",
        "demo-api",
        "--force",
        str(tmp_path / "layer.sbxenv.yaml"),
    ]
    assert handler_calls[0][0] == ["sbx", "ls", "--format", "json"]

    existing_runner = FakeRunner(
        lambda argv, _kwargs: result(argv, stdout=json.dumps(sandbox_list("demo-api")))
    )
    with pytest.raises(ConflictError, match="already exists"):
        SbxEnvironmentGateway(existing_runner).create_environment(
            EnvironmentCreateRequest(
                files=files,
                name="demo-api",
                confirmation=Confirmation.CONFIRMED,
            )
        )
    failed_create = SbxEnvironmentGateway(
        FakeRunner(
            lambda argv, _kwargs: (
                result(argv, stdout="[]") if argv[:2] == ["sbx", "ls"] else result(argv, code=3)
            )
        )
    )
    with pytest.raises(ConflictError, match="creation failed with exit status 3"):
        failed_create.create_environment(
            EnvironmentCreateRequest(
                files=files,
                name="demo-api",
                confirmation=Confirmation.CONFIRMED,
            )
        )


def test_adapter_remove_environment_stops_and_checks_presence(tmp_path: Path) -> None:
    files = [_env_file(tmp_path)]
    gateway = SbxEnvironmentGateway(FakeRunner())
    with pytest.raises(SecurityBlock, match="explicit confirmation is required before removing"):
        gateway.remove_environment(
            EnvironmentRemoveRequest(
                files=files,
                name="demo-api",
                confirmation=Confirmation.UNCONFIRMED,
            )
        )

    stop_calls: list[tuple[list[str], dict[str, Any]]] = []

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        stop_calls.append((list(argv), dict(kwargs)))
        return result(argv, stdout="[]")

    SbxEnvironmentGateway(FakeRunner(handler)).remove_environment(
        EnvironmentRemoveRequest(
            files=files,
            name="demo-api",
            confirmation=Confirmation.CONFIRMED,
        )
    )
    assert [call[0] for call in stop_calls] == [
        ["sbx", "stop", "demo-api"],
        [
            "sbx",
            "env",
            "rm",
            "--name",
            "demo-api",
            str(tmp_path / "layer.sbxenv.yaml"),
        ],
        ["sbx", "ls", "--format", "json"],
    ]
    assert stop_calls[0][1] == {"options": CommandOptions(failure_mode=CommandFailureMode.RETURN)}
    still_present = SbxEnvironmentGateway(
        FakeRunner(lambda argv, _kwargs: result(argv, stdout=json.dumps(sandbox_list("demo-api"))))
    )
    with pytest.raises(ConflictError, match="still present after native removal"):
        still_present.remove_environment(
            EnvironmentRemoveRequest(
                files=files,
                name="demo-api",
                confirmation=Confirmation.CONFIRMED,
            )
        )


def test_domain_and_adapter_exports_and_delegates(repo_root: Path) -> None:
    assert domain_environment.NativeEnvFile is NativeEnvFile
    assert domain_environment.SandboxInfo is SandboxInfo
    assert domain_environment.validate_native_environment is validate_native_environment
    assert domain_environment.assert_mountless is assert_mountless
    assert callable(domain_environment._collect_port_findings)
    assert callable(domain_environment._validate_host_workspace_declaration)
    assert domain_environment.LOOPBACK_HOSTS == LOOPBACK_HOSTS
    assert not (_ROOT / "environment.py").exists()
    loaded = load_native_env(repo_root, "config/environments/base.sbxenv.yaml")
    assert loaded.reference == "config/environments/base.sbxenv.yaml"
    project = repository(repo_root).project("demo-api")
    files = load_composition(repo_root, project)
    assert len(files) == 3
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout="native plan"))
    assert plan_environment(runner, files, "demo-api")[1] == "native plan"
    assert (
        SbxEnvironmentGateway(
            FakeRunner(lambda argv, _kwargs: result(argv, stdout="[]"))
        ).list_sandboxes()
        == []
    )


def test_consumers_use_domain_adapter_not_environment_shim() -> None:
    bootstrap_imports = _imports(_ROOT / "bootstrap.py")
    assert "sandboxspec.environment" not in bootstrap_imports
    assert "sandboxspec.adapters.sbx_environment" in bootstrap_imports
    for relative in (
        "services/backup_project.py",
        "services/connect_project.py",
        "services/project_commissioning.py",
        "services/project_context.py",
        "services/provision_project.py",
        "services/reconcile_project.py",
        "services/remove_project.py",
        "services/restore_project.py",
        "services/verify_project.py",
        "entrypoints/commands/backup.py",
        "entrypoints/commands/connect.py",
        "entrypoints/commands/init.py",
        "entrypoints/commands/remove.py",
        "entrypoints/commands/restore.py",
    ):
        imports = _imports(_ROOT / relative)
        assert "sandboxspec.environment" not in imports, relative
        assert "sandboxspec.adapters.sbx_environment" not in imports, relative
