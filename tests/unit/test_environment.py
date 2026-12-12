from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from lib import environment
from lib.errors import ConflictError, SecurityBlock
from tests.fake_runner import FakeRunner, inspect_payload, result, sandbox_list


def test_load_composition_and_hashes(repo_root: Path) -> None:
    from lib import config

    project = config.load_project(repo_root, "demo-api")
    files = environment.load_composition(repo_root, project)
    assert len(files) == 3
    assert files[-1].reference.endswith("demo-api.sbxenv.yaml")
    assert all(len(value) == 64 for value in environment.composition_hashes(files).values())


def test_native_plan_argv_is_explicit(repo_root: Path) -> None:
    from lib import config

    project = config.load_project(repo_root, "demo-api")
    files = environment.load_composition(repo_root, project)
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout="native plan"))
    argv, output = environment.plan_environment(runner, files, "demo-api")
    assert argv[:4] == ["sbx", "env", "plan", "--name"]
    assert argv[4] == "demo-api"
    assert all(str(path).startswith("/") for path in argv[5:])
    assert output == "native plan"


def test_create_refuses_existing_identity(repo_root: Path) -> None:
    from lib import config

    project = config.load_project(repo_root, "demo-api")
    files = environment.load_composition(repo_root, project)
    runner = FakeRunner(
        lambda argv, _kwargs: (
            result(argv, stdout=json.dumps(sandbox_list("demo-api"))) if argv[:2] == ["sbx", "ls"] else None
        )
    )
    with pytest.raises(ConflictError, match="already exists"):
        environment.create_environment(runner, files, "demo-api", confirmed=True)


def test_create_uses_skip_host_commands_and_inspects(repo_root: Path) -> None:
    from lib import config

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
    assert "--skip-host-commands" in create_call
    assert "--force" not in create_call


def test_create_uses_native_force_only_when_reviewed(repo_root: Path) -> None:
    from lib import config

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
    from lib import config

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
