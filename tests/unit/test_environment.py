from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sandboxspec import environment
from sandboxspec.errors import ConflictError, SecurityBlock
from tests.fake_runner import FakeRunner, inspect_payload, result, sandbox_list


def test_load_composition_and_hashes(repo_root: Path) -> None:
    from sandboxspec import config

    project = config.load_project(repo_root, "demo-api")
    files = environment.load_composition(repo_root, project)
    assert len(files) == 3
    assert files[-1].reference.endswith("demo-api.sbxenv.yaml")
    assert all(len(value) == 64 for value in environment.composition_hashes(files).values())


def test_native_plan_argv_is_explicit(repo_root: Path) -> None:
    from sandboxspec import config

    project = config.load_project(repo_root, "demo-api")
    files = environment.load_composition(repo_root, project)
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout="native plan"))
    argv, output = environment.plan_environment(runner, files, "demo-api")
    assert argv[:4] == ["sbx", "env", "plan", "--name"]
    assert argv[4] == "demo-api"
    assert all(str(path).startswith("/") for path in argv[5:])
    assert output == "native plan"


def test_create_refuses_existing_identity(repo_root: Path) -> None:
    from sandboxspec import config

    project = config.load_project(repo_root, "demo-api")
    files = environment.load_composition(repo_root, project)
    runner = FakeRunner(
        lambda argv, _kwargs: (
            result(argv, stdout=json.dumps(sandbox_list("demo-api"))) if argv[:2] == ["sbx", "ls"] else None
        )
    )
    with pytest.raises(ConflictError, match="already exists"):
        environment.create_environment(runner, files, "demo-api", confirmed=True)


def test_create_keeps_native_approval_and_inspects(repo_root: Path) -> None:
    from sandboxspec import config

    project = config.load_project(repo_root, "demo-api")
    files = environment.load_composition(repo_root, project)
    created = {"value": False}

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        if argv[:3] == ["sbx", "env", "create"]:
            created["value"] = True
            return result(argv)
        if argv[:2] == ["sbx", "inspect"]:
            return result(argv, stdout=json.dumps(inspect_payload("demo-api")))
        return None

    runner = FakeRunner(handler)
    environment.create_environment(runner, files, "demo-api", confirmed=True)
    assert created["value"]
    create_call = next(call for call in runner.calls if call[:3] == ["sbx", "env", "create"])
    assert "--skip-host-commands" not in create_call
    assert "--force" not in create_call


def test_create_uses_native_force_only_when_reviewed(repo_root: Path) -> None:
    from sandboxspec import config

    project = config.load_project(repo_root, "demo-api")
    files = environment.load_composition(repo_root, project)

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        if argv[:2] == ["sbx", "inspect"]:
            return result(argv, stdout=json.dumps(inspect_payload("demo-api")))
        return result(argv)

    runner = FakeRunner(handler)
    environment.create_environment(runner, files, "demo-api", confirmed=True, native_plan_approved=True)
    create_call = next(call for call in runner.calls if call[:3] == ["sbx", "env", "create"])
    assert "--force" in create_call


def test_assert_mountless_rejects_host_and_broad_ports() -> None:
    info = environment.SandboxInfo(
        name="demo-api",
        id="id",
        agent="opencode",
        state="running",
        detached=True,
        cpus=4,
        memory="8g",
        ports=("0.0.0.0:8080->8080/tcp4",),
        workspace=None,
        host_mounts=(),
        runtime_mounts=(),
        effective_working_dir="/home/agent/workspace",
        secrets=(),
        mcp_servers=(),
        network_scope="sandbox",
        raw={},
    )
    with pytest.raises(SecurityBlock, match="non-loopback"):
        environment.assert_mountless(info)
    host = environment.SandboxInfo(
        name="demo-api",
        id="id",
        agent="opencode",
        state="running",
        detached=True,
        cpus=4,
        memory="8g",
        ports=(),
        workspace=None,
        host_mounts=("/host",),
        runtime_mounts=(),
        effective_working_dir="/home/agent/workspace",
        secrets=(),
        mcp_servers=(),
        network_scope="sandbox",
        raw={},
    )
    with pytest.raises(SecurityBlock, match="host mounts"):
        environment.assert_mountless(host)


def test_identity_id_mismatch(repo_root: Path) -> None:
    from sandboxspec import config

    project = config.load_project(repo_root, "demo-api")
    info = environment.SandboxInfo(
        name="demo-api",
        id="new-id",
        agent="opencode",
        state="running",
        detached=True,
        cpus=4,
        memory="8g",
        ports=(),
        workspace=None,
        host_mounts=(),
        runtime_mounts=(),
        effective_working_dir="/home/agent/workspace",
        secrets=(),
        mcp_servers=(),
        network_scope="sandbox",
        raw={},
    )
    with pytest.raises(ConflictError, match="identity changed"):
        environment.assert_project_identity(info, project, expected_id="old-id")


FEATURE_CASES = [
    ({"workspace": "."}, "S02", "workspace"),
    ({"additionalWorkspaces": [{"path": "./shared"}]}, "S02", "additionalWorkspaces"),
    ({"mounts": {"/home/agent/history": "./history"}}, "S02", "mounts"),
    ({"lifecycle": {"initialize": [{"command": "true"}]}}, "S07", "lifecycle"),
    ({"mcp": {"servers": []}}, "S03", "mcp"),
    ({"bindings": {"github": {"apiKey": {"domains": ["api.github.com"]}}}}, "S03", "bindings"),
    ({"env": {"API_KEY": "sk-abcdefghijklmnopqrstuvwxyz"}}, "S06", "env.API_KEY"),
    ({"secrets": {"openai": {"value": "literal"}}}, "S06", "secrets.openai.value"),
    ({"secrets": {"openai": {"command": "cat key"}}}, "S07", "secrets.openai.command"),
    ({"secrets": {"openai": {"ref": "vault://x"}}}, "S06", "secrets.openai.ref"),
    ({"registries": {"ghcr.io": {"secret": {"value": "literal"}}}}, "S06", "registries.ghcr.io.secret.value"),
    ({"registries": {"ghcr.io": {"secret": {"command": "gh auth token"}}}}, "S07", "registries.ghcr.io.secret.command"),
    ({"ports": [{"sandbox": 80, "host": 80, "hostIP": "0.0.0.0"}]}, "S05", "ports[0].hostIP"),
    ({"sandboxOptions": {"template": "custom"}}, "S03", "sandboxOptions.template"),
    ({"sandboxOptions": {"profile": "corp"}}, "S03", "sandboxOptions.profile"),
    ({"sandboxOptions": {"gpu": True}}, "S03", "sandboxOptions.gpu"),
    ({"sandboxOptions": {"display": True}}, "S03", "sandboxOptions.display"),
    ({"sandboxOptions": {"usb": ["0:1"]}}, "S03", "sandboxOptions.usb"),
    ({"sandboxOptions": {"writableEnvFiles": True}}, "S07", "sandboxOptions.writableEnvFiles"),
    ({"sandboxOptions": {"skills": "readwrite"}}, "S03", "sandboxOptions.skills"),
    ({"sandboxOptions": {"fuse": True}}, "S03", "sandboxOptions.fuse"),
    ({"sandboxOptions": {"mounts": {"/history": "./history"}}}, "S02", "sandboxOptions.mounts"),
]


@pytest.mark.parametrize("mutation, code, field", FEATURE_CASES)
def test_warn_mode_reports_all_vendor_features(mutation: dict[str, Any], code: str, field: str) -> None:
    data = {"schemaVersion": "1", "agent": "opencode", **mutation}
    findings = environment.validate_native_environment(data, "layer.sbxenv.yaml", mode="warn")
    assert any(finding.code == code and finding.field == field for finding in findings)


def test_warn_mode_does_not_raise_and_enforced_does() -> None:
    data = {
        "schemaVersion": "1",
        "agent": "opencode",
        "workspace": ".",
        "lifecycle": {"initialize": [{"command": "true"}]},
    }
    findings = environment.validate_native_environment(data, "warn.sbxenv.yaml", mode="warn")
    assert {finding.field for finding in findings} == {"workspace", "lifecycle"}
    with pytest.raises(SecurityBlock):
        environment.validate_native_environment(data, "enforced.sbxenv.yaml")


def test_kits_pass_through_native_forms_in_both_modes() -> None:
    entries = [
        "docker.io/sbx/opencode@sha256:" + "a" * 64,
        "docker.io/sbx/playwright:1.61.1",
        {"source": "./kits/tool", "args": {"version": "${{ env.args.channel }}"}},
        "git+https://github.com/example/kits?ref=main",
        "./kits/tool.zip",
        "docker.io/sbx/duplicate",
        "docker.io/sbx/duplicate",
    ]
    data = {"schemaVersion": "1", "agent": "opencode", "kits": entries}
    for mode in ("enforced", "warn"):
        assert environment.validate_native_environment(data, "kits.sbxenv.yaml", mode=mode) == []
    files = [
        environment.NativeEnvFile(
            reference="projects/demo-api.sbxenv.yaml",
            path=Path("/tmp/placeholder.sbxenv.yaml"),
            data=data,
            sha256="0" * 64,
        )
    ]
    assert environment.declared_kits(files) == [
        {"environment_file": "projects/demo-api.sbxenv.yaml", "entries": entries}
    ]


def test_assert_mountless_warn_mode_returns_findings() -> None:
    info = environment.SandboxInfo(
        name="demo-api",
        id="id",
        agent="opencode",
        state="running",
        detached=True,
        cpus=4,
        memory="8g",
        ports=("0.0.0.0:8080->8080/tcp4",),
        workspace="/host/project",
        host_mounts=("/host",),
        runtime_mounts=(),
        effective_working_dir="/home/agent/workspace",
        secrets=(),
        mcp_servers=("server",),
        network_scope="sandbox",
        raw={},
    )
    findings = environment.assert_mountless(info, mode="warn")
    assert {finding.code for finding in findings} == {"S02", "S05", "S03"}
    assert any(finding.field == "workspace" for finding in findings)
    with pytest.raises(SecurityBlock, match="workspace mount"):
        environment.assert_mountless(info, mode="enforced")


def test_create_environment_mode_controls_inspection(repo_root: Path, tmp_path: Path) -> None:
    from sandboxspec import config

    project = config.load_project(repo_root, "demo-api")
    files = environment.load_composition(repo_root, project)

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        if argv[:2] == ["sbx", "inspect"]:
            return result(argv, stdout=json.dumps(inspect_payload("demo-api", workspace="/host/project")))
        return result(argv)

    runner = FakeRunner(handler)
    warnings = environment.create_environment(runner, files, "demo-api", confirmed=True, mode="warn")
    assert any(finding.field == "workspace" for finding in warnings)
    with pytest.raises(SecurityBlock, match="workspace mount"):
        environment.create_environment(FakeRunner(handler), files, "demo-api", confirmed=True, mode="enforced")


def test_load_composition_warn_mode_collects_warnings(repo_root: Path, tmp_path: Path) -> None:
    import shutil

    import yaml

    root = tmp_path / "repo"
    shutil.copytree(repo_root / "config", root / "config")
    shutil.copytree(repo_root / "projects", root / "projects")
    env_path = root / "projects/demo-api.sbxenv.yaml"
    data = yaml.safe_load(env_path.read_text(encoding="utf-8"))
    data["workspace"] = "."
    data["kits"] = [{"source": "./kits/tool", "args": {"version": "1"}}]
    env_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    project_path = root / "projects/demo-api.yaml"
    project = yaml.safe_load(project_path.read_text(encoding="utf-8"))
    project["security"] = {"mode": "warn"}
    project_path.write_text(yaml.safe_dump(project), encoding="utf-8")
    from sandboxspec import config

    loaded_project = config.load_project(root, "demo-api")
    files = environment.load_composition(root, loaded_project)
    assert loaded_project["security"]["mode"] == "warn"
    warnings = [finding for env in files for finding in env.warnings]
    assert any(finding.field == "workspace" and finding.source.endswith("demo-api.sbxenv.yaml") for finding in warnings)
    assert environment.declared_kits(files)
