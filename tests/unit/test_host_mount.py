from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import os
import shutil
import tarfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from sandboxspec import bootstrap
from sandboxspec.adapters.archive_store import ArchiveStore
from sandboxspec.adapters.catalog_repository import workspace_manifest_path
from sandboxspec.adapters.state_store import BackupIndex, StateStore
from sandboxspec.domain import environment, network
from sandboxspec.domain.errors import BackupError, ConfigError, SecurityBlock
from sandboxspec.domain.project import WorkspaceContract, WorkspaceGitSpec
from sandboxspec.entrypoints.cli import main as app_main
from sandboxspec.entrypoints.commands import restore
from sandboxspec.services import project_commissioning
from sandboxspec.services.project_context import recreation_reasons
from tests.fake_runner import (
    FakeRunner,
    inspect_payload,
    policy_payload,
    result,
    sandbox_list,
    settings_payload,
)
from tests.support import (
    create_backup,
    create_environment,
    load_composition,
    load_project_context,
    provision_plan,
    repository,
    scaffold_project,
    verify_project,
    write_receipt,
)


def _host_project(repo_root: Path, tmp_path: Path, name: str = "host-api") -> Path:
    project_dir = tmp_path / name
    project_dir.mkdir(parents=True)
    (project_dir / "pyproject.toml").write_text("[project]\nname = 'host-api'\n", encoding="utf-8")
    scaffold_project(project_dir, catalog_root=repo_root, host_workspace=True)
    return project_dir.resolve()


def _context_runner(project_dir: Path, name: str = "host-api") -> FakeRunner:
    def handler(  # noqa: PLR0911  fake native CLI dispatcher
        argv: list[str], _kwargs: dict[str, Any]
    ):
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout="ENVIRONMENT\n  Name: host-api\n")
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": []}))
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        if argv[:2] == ["sbx", "inspect"]:
            return result(
                argv,
                stdout=json.dumps(
                    inspect_payload(
                        name,
                        workspace=str(project_dir),
                        host_mounts=[],
                        effective_working_dir=str(project_dir),
                    )
                ),
            )
        return result(argv)

    return FakeRunner(handler)


def test_scaffold_host_workspace_manifest_and_composition(repo_root: Path, tmp_path: Path) -> None:
    project_dir = _host_project(repo_root, tmp_path)
    raw_manifest = yaml.safe_load(workspace_manifest_path(project_dir).read_text(encoding="utf-8"))
    assert raw_manifest["workspace"] == {"mount": "host", "git": {"mode": "existing"}}
    raw_env = yaml.safe_load(
        (project_dir / ".sandbox/host-api.sbxenv.yaml").read_text(encoding="utf-8"),
    )
    assert raw_env["workspace"] == ".."

    loaded = repository(repo_root).project(None, project_root=project_dir)
    assert loaded.workspace.to_dict() == {
        "mount": "host",
        "directory": str(project_dir),
        "git": {"mode": "existing", "branch": "main", "remote": None},
    }
    files = load_composition(repo_root, loaded, project_root=project_dir)
    assert all(env.warnings == () for env in files)
    native = files[-1].data["workspace"]
    assert native == ".."


def test_scaffold_cli_host_workspace(repo_root: Path, tmp_path: Path, monkeypatch, capsys) -> None:
    project_dir = tmp_path / "cli-host"
    project_dir.mkdir()
    (project_dir / "pyproject.toml").write_text("[project]\nname = 'cli-host'\n", encoding="utf-8")
    monkeypatch.chdir(project_dir)
    assert app_main(["init", "--host-workspace"]) == 0
    output = capsys.readouterr().out
    assert "workspace mount: host" in output
    loaded = repository(repo_root).project(None, project_root=project_dir)
    assert loaded.workspace.mount == "host"


@pytest.mark.parametrize(
    ("workspace", "message"),
    [
        (
            {"directory": "/home/agent/workspace/x", "mount": "host", "git": {"mode": "existing"}},
            "directory must be omitted",
        ),
        (
            {"mount": "host", "git": {"mode": "init"}},
            "one of: existing",
        ),
        (
            {"mount": "host", "git": {"mode": "clone"}},
            "one of: existing",
        ),
    ],
)
def test_host_workspace_manifest_rejections(
    repo_root: Path,
    tmp_path: Path,
    workspace: dict[str, Any],
    message: str,
) -> None:
    project_dir = _host_project(repo_root, tmp_path)
    manifest_path = workspace_manifest_path(project_dir)
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    manifest["workspace"] = workspace
    manifest_path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    with pytest.raises(ConfigError, match=message):
        repository(repo_root).project(None, project_root=project_dir)


def test_host_workspace_rejected_for_legacy_project(repo_root: Path, tmp_path: Path) -> None:
    root = tmp_path / "repo"
    shutil.copytree(repo_root / "config", root / "config")
    shutil.copytree(repo_root / "projects", root / "projects")
    path = root / "projects/demo-api.yaml"
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    raw["workspace"] = {"mount": "host"}
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ConfigError, match="requires project-owned"):
        repository(root).project("demo-api")


@pytest.mark.parametrize(
    ("workspace", "message"),
    [
        (".", "must resolve to the project root"),
        (
            {"path": "..", "clone": True},
            "clone mode is not a host mount",
        ),
        ("${{ env.projectDir }}", "variable expressions"),
        (None, "must declare a path"),
    ],
)
def test_host_workspace_native_declaration_rejections(
    tmp_path: Path,
    workspace: Any,
    message: str,
) -> None:
    project_dir = tmp_path / "project"
    project_dir.mkdir()
    env_path = project_dir / ".sandbox" / "project.sbxenv.yaml"
    data = {"schemaVersion": "1", "name": "project", "agent": "opencode", "workspace": workspace}
    with pytest.raises(SecurityBlock, match=message):
        environment.validate_native_environment(
            data,
            "project.sbxenv.yaml",
            host_root=project_dir,
            env_path=env_path,
        )


def test_host_workspace_valid_declaration_accepted_in_enforced_and_other_findings_remain(
    tmp_path: Path,
) -> None:
    project_dir = tmp_path / "project"
    project_dir.mkdir()
    env_path = project_dir / ".sandbox" / "project.sbxenv.yaml"
    data = {"schemaVersion": "1", "name": "project", "agent": "opencode", "workspace": ".."}
    assert (
        environment.validate_native_environment(
            data, "project.sbxenv.yaml", host_root=project_dir, env_path=env_path
        )
        == []
    )
    data["additionalWorkspaces"] = [{"path": "../other"}]
    with pytest.raises(SecurityBlock, match="additionalWorkspaces"):
        environment.validate_native_environment(
            data,
            "project.sbxenv.yaml",
            mode="enforced",
            host_root=project_dir,
            env_path=env_path,
        )
    findings = environment.validate_native_environment(
        data,
        "project.sbxenv.yaml",
        mode="warn",
        host_root=project_dir,
        env_path=env_path,
    )
    assert [finding.field for finding in findings] == ["additionalWorkspaces"]


def test_host_composition_requires_exact_workspace_declaration(
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = _host_project(repo_root, tmp_path)
    env_path = project_dir / ".sandbox/host-api.sbxenv.yaml"
    data = yaml.safe_load(env_path.read_text(encoding="utf-8"))
    data["workspace"] = "."
    env_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    loaded = repository(repo_root).project(None, project_root=project_dir)
    with pytest.raises(SecurityBlock, match="project root"):
        load_composition(repo_root, loaded, project_root=project_dir)

    data.pop("workspace")
    env_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(SecurityBlock, match="requires a native `workspace` declaration"):
        load_composition(repo_root, loaded, project_root=project_dir)


def _info(
    *,
    workspace: Any = None,
    effective_working_dir: str = "/home/agent/workspace",
    host_mounts: tuple[Any, ...] = (),
    runtime_mounts: tuple[Any, ...] = (),
    ports: tuple[Any, ...] = (),
) -> environment.SandboxInfo:
    return environment.SandboxInfo(
        name="host-api",
        id="id",
        agent="opencode",
        state="running",
        detached=True,
        cpus=4,
        memory="8g",
        ports=ports,
        workspace=workspace,
        host_mounts=host_mounts,
        runtime_mounts=runtime_mounts,
        effective_working_dir=effective_working_dir,
        secrets=(),
        mcp_servers=(),
        network_scope="sandbox",
        raw={},
    )


def test_workspace_contract_host_matches_exact_project_root(tmp_path: Path) -> None:
    project_dir = (tmp_path / "project").resolve()
    project_dir.mkdir()
    contract = WorkspaceContract(
        mount="host",
        directory=str(project_dir),
        git=WorkspaceGitSpec(mode="existing"),
    )
    info = _info(
        workspace=str(project_dir),
        effective_working_dir=str(project_dir),
        host_mounts=(str(project_dir),),
    )
    assert environment.assert_workspace_contract(info, contract, mode="enforced") == []
    findings = environment.assert_workspace_contract(
        _info(
            workspace=str(project_dir),
            effective_working_dir=str(project_dir),
            ports=("0.0.0.0:8080->8080/tcp4",),
        ),
        contract,
        mode="warn",
    )
    assert {finding.code for finding in findings} == {"S05"}
    with pytest.raises(SecurityBlock, match="non-loopback"):
        environment.assert_workspace_contract(
            _info(
                workspace=str(project_dir),
                effective_working_dir=str(project_dir),
                ports=("0.0.0.0:8080->8080/tcp4",),
            ),
            contract,
            mode="enforced",
        )


def test_workspace_contract_host_mismatches_are_hard_in_warn_mode(tmp_path: Path) -> None:
    project_dir = (tmp_path / "project").resolve()
    project_dir.mkdir()
    other = (tmp_path / "other").resolve()
    other.mkdir()
    contract = WorkspaceContract(
        mount="host",
        directory=str(project_dir),
        git=WorkspaceGitSpec(mode="existing"),
    )
    cases = [
        (_info(workspace=None), "is mountless"),
        (_info(workspace=str(other), effective_working_dir=str(project_dir)), "does not match"),
        (
            _info(workspace=str(project_dir), effective_working_dir=str(other)),
            "effective working directory",
        ),
        (
            _info(
                workspace=str(project_dir),
                effective_working_dir=str(project_dir),
                host_mounts=(str(other),),
            ),
            "unexpected host mounts",
        ),
        (
            _info(
                workspace=str(project_dir),
                effective_working_dir=str(project_dir),
                runtime_mounts=("/run",),
            ),
            "runtime mounts",
        ),
    ]
    for info, message in cases:
        with pytest.raises(SecurityBlock, match=message):
            environment.assert_workspace_contract(info, contract, mode="warn")


def _native_mount(host: Path, *, read_only: bool, target: Path | None = None) -> dict[str, Any]:
    return {
        "host_path": str(host),
        "container_target": str(target or host),
        "read_only": read_only,
    }


def test_workspace_contract_host_accepts_read_only_sbxenv_mount(tmp_path: Path) -> None:
    """Native sbx 0.57 also mounts the project sbxenv file read-only inside the root."""
    project_dir = (tmp_path / "project").resolve()
    env_file = project_dir / ".sandbox" / "host-api.sbxenv.yaml"
    env_file.parent.mkdir(parents=True)
    env_file.write_text("name: host-api\n", encoding="utf-8")
    contract = WorkspaceContract(
        mount="host", directory=str(project_dir), git=WorkspaceGitSpec(mode="existing")
    )
    info = _info(
        workspace=str(project_dir),
        effective_working_dir=str(project_dir),
        host_mounts=(
            _native_mount(project_dir, read_only=False),
            _native_mount(env_file, read_only=True),
        ),
    )
    assert environment.assert_workspace_contract(info, contract, mode="enforced") == []


@pytest.mark.parametrize(
    ("relative", "read_only", "target"),
    [
        (".sandbox/host-api.sbxenv.yaml", False, None),
        (".sandbox/host-api.sbxenv.yaml", True, "elsewhere"),
        (".sandbox/sandbox.yaml", True, None),
        ("host-api.sbxenv.yaml", True, None),
        (".sandbox/nested/host-api.sbxenv.yaml", True, None),
        ("../other/.sandbox/host-api.sbxenv.yaml", True, None),
        (".sandbox/link.sbxenv.yaml", True, None),
    ],
)
def test_workspace_contract_host_rejects_other_extra_mounts(
    tmp_path: Path, relative: str, *, read_only: bool, target: str | None
) -> None:
    project_dir = (tmp_path / "project").resolve()
    (project_dir / ".sandbox").mkdir(parents=True)
    (project_dir / ".sandbox" / "link.sbxenv.yaml").symlink_to(tmp_path / "outside")
    contract = WorkspaceContract(
        mount="host", directory=str(project_dir), git=WorkspaceGitSpec(mode="existing")
    )
    info = _info(
        workspace=str(project_dir),
        effective_working_dir=str(project_dir),
        host_mounts=(
            _native_mount(
                project_dir / relative,
                read_only=read_only,
                target=tmp_path / target if target else None,
            ),
        ),
    )
    with pytest.raises(SecurityBlock, match="unexpected host mounts"):
        environment.assert_workspace_contract(info, contract, mode="warn")


def test_create_environment_host_contract_inspects_expected_mount(
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = _host_project(repo_root, tmp_path)
    loaded = repository(repo_root).project(None, project_root=project_dir)
    files = load_composition(repo_root, loaded, project_root=project_dir)

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        if argv[:2] == ["sbx", "inspect"]:
            return result(
                argv,
                stdout=json.dumps(
                    inspect_payload(
                        "host-api",
                        workspace=str(project_dir),
                        host_mounts=[],
                        effective_working_dir=str(project_dir),
                    )
                ),
            )
        return result(argv)

    assert (
        create_environment(
            FakeRunner(handler),
            files,
            "host-api",
            confirmed=True,
            workspace=loaded.workspace,
        )
        == []
    )

    def mountless_handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        if argv[:2] == ["sbx", "inspect"]:
            return result(argv, stdout=json.dumps(inspect_payload("host-api")))
        return result(argv)

    with pytest.raises(SecurityBlock, match="is mountless"):
        create_environment(
            FakeRunner(mountless_handler),
            files,
            "host-api",
            confirmed=True,
            workspace=loaded.workspace,
        )


def test_host_provision_plan_receipt_recreation_and_workspace_init(
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = _host_project(repo_root, tmp_path)
    state = StateStore(tmp_path / "state")
    runner = _context_runner(project_dir)
    context = load_project_context(
        None,
        root=repo_root,
        state=state,
        runner=runner,
        project_root=project_dir,
    )
    assert context.security_issues == []
    plan = provision_plan(context)
    assert f"Workspace mount: host ({project_dir})" in plan.body
    assert "WARN host-mounted workspace" in plan.body

    runner.calls.clear()
    project_commissioning.initialize_workspace(
        context, bootstrap.build_project_commissioning_ports(context)
    )
    assert runner.calls == []

    write_receipt(
        context,
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=None,
        status="commissioned",
    )
    receipt = state.read_receipt("host-api")
    assert receipt is not None
    assert receipt["workspace"] == {"mount": "host", "directory": str(project_dir)}
    reloaded = load_project_context(
        None,
        root=repo_root,
        state=state,
        runner=runner,
        project_root=project_dir,
    )
    assert not any("workspace mount contract" in reason for reason in recreation_reasons(reloaded))
    assert reloaded.receipt is not None
    reloaded.receipt = reloaded.receipt.with_updates(
        workspace={"mount": "host", "directory": str(tmp_path / "other")}
    )
    assert any(
        "workspace mount contract changed" in reason for reason in recreation_reasons(reloaded)
    )


def test_host_preflight_requires_existing_project_root(repo_root: Path, tmp_path: Path) -> None:
    project_dir = _host_project(repo_root, tmp_path)
    context = load_project_context(
        None,
        root=repo_root,
        state=StateStore(tmp_path / "state"),
        runner=_context_runner(project_dir),
        project_root=project_dir,
    )
    missing = tmp_path / "missing"
    context.project = dataclasses.replace(
        context.project,
        workspace=dataclasses.replace(context.project.workspace, directory=str(missing)),
    )
    with pytest.raises(SecurityBlock, match="does not exist or is not a directory"):
        project_commissioning.workspace_preflight(context)


def test_host_verify_reports_contract_and_mismatch_fails(  # noqa: C901, PLR0915  contract test
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = _host_project(repo_root, tmp_path)
    state = StateStore(tmp_path / "state")
    context = load_project_context(
        None,
        root=repo_root,
        state=state,
        runner=_context_runner(project_dir),
        project_root=project_dir,
    )
    desired = context.composed
    expected: dict[str, bool] = {}
    for rule in desired.all_rules():
        target = network._probe_target(rule.destination)
        expected[target] = rule.decision == "allow"
    observed_workspace = {"value": str(project_dir)}

    def handler(  # noqa: PLR0911  fake native CLI dispatcher
        argv: list[str], _kwargs: dict[str, Any]
    ):
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout=json.dumps(sandbox_list("host-api")))
        if argv[:2] == ["sbx", "inspect"]:
            return result(
                argv,
                stdout=json.dumps(
                    inspect_payload(
                        "host-api",
                        workspace=observed_workspace["value"],
                        host_mounts=[],
                        effective_working_dir=observed_workspace["value"],
                        ports=["127.0.0.1:8080->8080/tcp4"],
                    )
                ),
            )
        if argv[:2] == ["sbx", "settings"]:
            return result(argv, stdout=json.dumps(settings_payload()))
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps(policy_payload([])))
        if argv[:4] == ["sbx", "policy", "check", "network"]:
            target = argv[-1]
            return result(
                argv,
                stdout=json.dumps(
                    {
                        "allowed": expected.get(target, False),
                        "target": target,
                        "context": "sandbox:host-api",
                        "rule": "test",
                        "reason": "",
                    }
                ),
            )
        if argv[:2] == ["sbx", "exec"]:
            return result(argv, code=1, stderr="not running")
        return None

    runner = FakeRunner(handler)
    context = load_project_context(
        None,
        root=repo_root,
        state=state,
        runner=runner,
        project_root=project_dir,
    )
    write_receipt(
        context,
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=None,
        status="commissioned",
    )
    context = load_project_context(
        None,
        root=repo_root,
        state=state,
        runner=runner,
        project_root=project_dir,
    )
    report = verify_project(context)
    checks = {check.name: check for check in report.checks}
    assert report.failed is False
    assert checks["workspace contract and loopback"].status == "PASS"
    assert "host-mounted project root" in checks["workspace contract and loopback"].detail
    assert checks["workspace contract"].status == "PASS"
    assert any("host-mounted workspace" in warning for warning in report.warnings)

    observed_workspace["value"] = str(tmp_path / "other")
    report = verify_project(context)
    checks = {check.name: check for check in report.checks}
    assert report.failed is True
    assert checks["workspace contract and loopback"].status == "FAIL"


def test_host_backup_skips_source_and_validates_without_archive(
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = _host_project(repo_root, tmp_path)
    loaded = repository(repo_root).project(None, project_root=project_dir)
    loaded = dataclasses.replace(loaded, backup=dataclasses.replace(loaded.backup, sessions=False))
    files = load_composition(repo_root, loaded, project_root=project_dir)
    platform = repository(repo_root).platform()
    state = StateStore(tmp_path / "state")

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "inspect"]:
            return result(
                argv,
                stdout=json.dumps(
                    inspect_payload(
                        "host-api",
                        workspace=str(project_dir),
                        host_mounts=[],
                        effective_working_dir=str(project_dir),
                    )
                ),
            )
        return result(argv)

    runner = FakeRunner(handler)
    result_backup = create_backup(
        runner,
        state=state,
        project=loaded,
        files=files,
        platform=platform,
        repo_root=repo_root,
        project_root=project_dir,
    )
    assert result_backup.archive_sha256 is None
    manifest = result_backup.manifest
    assert manifest["workspace_backup"] == "host-skipped"
    assert manifest["archive"] is None
    assert manifest["git"] is None
    assert "source" not in manifest["categories_included"]
    assert "git" not in manifest["categories_included"]
    assert not (result_backup.directory / "backup.tar.gz").exists()
    assert not any(call[:2] == ["sbx", "cp"] for call in runner.calls)
    assert not any("tar" in call for call in runner.calls)
    assert (
        ArchiveStore().validate_backup(result_backup.directory, max_uncompressed_gib=1) == manifest
    )

    manifest["archive"] = {"path": "backup.tar.gz", "sha256": "0" * 64}
    (result_backup.directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(BackupError, match="must not declare an archive"):
        ArchiveStore().validate_backup(result_backup.directory, max_uncompressed_gib=1)


def _guest_backup_fixture(state: StateStore, project: str = "other") -> str:
    backup_id = f"{project}-1"
    directory = state.path("backups", backup_id)
    directory.mkdir(parents=True)
    archive = directory / "backup.tar.gz"
    with tarfile.open(archive, "w:gz") as handle:
        info = tarfile.TarInfo("workspace/a.txt")
        data = b"hello"
        info.size = len(data)
        handle.addfile(info, io.BytesIO(data))
    manifest = {
        "schema_version": 1,
        "backup_id": backup_id,
        "project": project,
        "complete": True,
        "archive": {
            "path": "backup.tar.gz",
            "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        },
    }
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    BackupIndex(state).add(
        {
            "backup_id": backup_id,
            "project": project,
            "path": str(directory),
            "created_at": "2026-01-01T00:00:00Z",
            "complete": True,
        }
    )
    return backup_id


def test_restore_refuses_host_skipped_backup_and_host_target(
    repo_root: Path, tmp_path: Path, monkeypatch
) -> None:
    project_dir = _host_project(repo_root, tmp_path)
    state_root = tmp_path / "state"
    monkeypatch.setenv("SANDBOXSPEC_STATE", str(state_root))
    state = StateStore(state_root)
    loaded = repository(repo_root).project(None, project_root=project_dir)
    loaded = dataclasses.replace(loaded, backup=dataclasses.replace(loaded.backup, sessions=False))
    files = load_composition(repo_root, loaded, project_root=project_dir)
    platform = repository(repo_root).platform()

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "inspect"]:
            return result(
                argv,
                stdout=json.dumps(
                    inspect_payload(
                        "host-api",
                        workspace=str(project_dir),
                        host_mounts=[],
                        effective_working_dir=str(project_dir),
                    )
                ),
            )
        return result(argv)

    created = create_backup(
        FakeRunner(handler),
        state=state,
        project=loaded,
        files=files,
        platform=platform,
        repo_root=repo_root,
        project_root=project_dir,
    )
    monkeypatch.chdir(project_dir)
    with pytest.raises(SecurityBlock, match="host-skipped backups"):
        restore.main(["--project", "host-api", "--backup", created.backup_id])

    guest_backup = _guest_backup_fixture(state)
    with pytest.raises(SecurityBlock, match="host-mounted workspace"):
        restore.main(["--project", "host-api", "--backup", guest_backup])
    assert os.environ.get("SANDBOXSPEC_STATE") == str(state_root)
