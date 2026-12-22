from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from sandboxspec import bootstrap
from sandboxspec.adapters.catalog_repository import (
    discover_workspace_project,
    workspace_manifest_path,
)
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import scaffold as scaffold_domain
from sandboxspec.domain import variables
from sandboxspec.domain.errors import ConfigError, ConflictError
from sandboxspec.entrypoints.cli import main as app_main
from tests.fake_runner import FakeRunner, result
from tests.support import (
    compose_opencode_config,
    compose_profiles,
    load_composition,
    load_project_context,
    project_config_hashes,
    provision_plan,
    repository,
    resolve_template,
    scaffold_project,
    write_receipt,
)


def _runner() -> FakeRunner:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout="ENVIRONMENT\n  Name: workspace-api\n")
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": []}))
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        return result(argv)

    return FakeRunner(handler)


def _project_dir(tmp_path: Path, name: str = "workspace-api") -> Path:
    directory = tmp_path / name
    directory.mkdir(parents=True)
    (directory / "pyproject.toml").write_text(
        "[project]\nname = 'workspace-api'\n", encoding="utf-8"
    )
    return directory


def _edit_manifest(project_dir: Path, mutate) -> None:
    path = workspace_manifest_path(project_dir)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    mutate(data)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def test_scaffold_and_project_owned_plan(  # noqa: PLR0915  contract test
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = _project_dir(tmp_path)
    created = scaffold_project(project_dir, catalog_root=repo_root)
    assert created.project_name == "workspace-api"
    assert created.template == "python"
    assert "python" in created.profiles
    assert "local-only" in created.profiles
    assert created.inference_mode == "local-only"
    assert created.local_endpoint == scaffold_domain.DEFAULT_LLM_ENDPOINT_TEMPLATE
    assert created.manifest.is_file()
    assert created.environment_file.is_file()

    loaded = repository(repo_root).project(None, project_root=project_dir)
    assert loaded.environment.files == (
        "catalog:environments/base.sbxenv.yaml",
        "catalog:environments/python.sbxenv.yaml",
        "workspace-api.sbxenv.yaml",
    )
    assert loaded.opencode.files == (
        "catalog:opencode/base.json",
        "catalog:opencode/local.json",
    )
    assert loaded.inference.mode == "local-only"
    assert loaded.inference.local is not None
    assert loaded.inference.local.endpoint == scaffold_domain.DEFAULT_LLM_ENDPOINT_TEMPLATE

    files = load_composition(repo_root, loaded, project_root=project_dir)
    assert len(files) == 3
    assert files[0].path == (repo_root / "config/environments/base.sbxenv.yaml").resolve()
    assert files[1].path == (repo_root / "config/environments/python.sbxenv.yaml").resolve()
    assert files[2].path == (project_dir / ".sandbox/workspace-api.sbxenv.yaml").resolve()

    state = StateStore(tmp_path / "state")
    context = load_project_context(
        "workspace-api",
        root=repo_root,
        state=state,
        runner=_runner(),
        project_root=project_dir,
    )
    assert context.security_issues == []
    assert context.local_endpoint == scaffold_domain.DEFAULT_LOCAL_ENDPOINT
    plan = provision_plan(context)
    assert plan.title == "Project provisioning plan"
    assert "catalog:environments/base.sbxenv.yaml" in plan.body
    assert "python" in context.template.order
    assert "local endpoint: http://127.0.0.1:11434/v1" in plan.body
    assert "Inference:" in plan.body

    config_hashes = project_config_hashes(context)
    assert set(config_hashes) == {"project", "environment", "opencode", "template", "network"}
    write_receipt(
        context,
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=None,
        status="commissioned",
    )
    receipt = state.read_receipt("workspace-api")
    assert receipt is not None
    assert receipt["source"]["layout"] == "workspace"
    assert receipt["source"]["project_root"] == str(project_dir.resolve())
    assert receipt["config_hashes"] == config_hashes


def test_workspace_discovery_and_cli_target_resolution(repo_root: Path, tmp_path: Path) -> None:
    project_dir = _project_dir(tmp_path)
    scaffold_project(project_dir, catalog_root=repo_root)
    nested = project_dir / "src" / "package"
    nested.mkdir(parents=True)
    location = discover_workspace_project(nested)
    assert location is not None
    assert location.project_root == project_dir.resolve()
    assert location.manifest == workspace_manifest_path(project_dir.resolve())

    target = bootstrap.resolve_project_target(None, start_dir=nested, catalog_root=repo_root)
    assert target.name == "workspace-api"
    assert target.project_root == project_dir.resolve()
    assert target.catalog_root == repo_root.resolve()

    legacy = bootstrap.resolve_project_target(
        "demo-api", start_dir=repo_root, catalog_root=repo_root
    )
    assert legacy.name == "demo-api"
    assert legacy.project_root is None

    with pytest.raises(ConfigError, match="workspace manifest declares"):
        bootstrap.resolve_project_target("other-project", start_dir=nested, catalog_root=repo_root)


def test_project_references_cannot_escape_or_shadow_catalog(
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = _project_dir(tmp_path)
    scaffold_project(project_dir, catalog_root=repo_root)
    outside = tmp_path / "outside.sbxenv.yaml"
    outside.write_text(
        'schemaVersion: "1"\nname: workspace-api\nagent: opencode\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="may not contain"):
        repository(repo_root).resolve_reference(
            "../outside.sbxenv.yaml",
            project_root=project_dir,
            allowed_suffixes=(".yaml",),
        )
    with pytest.raises(ConfigError, match="relative to the repository"):
        repository(repo_root).resolve_reference(
            str(outside),
            project_root=project_dir,
            allowed_suffixes=(".yaml",),
        )
    with pytest.raises(ConfigError, match="may not contain"):
        repository(repo_root).resolve_reference(
            "catalog:../platform.yaml",
            project_root=project_dir,
            allowed_suffixes=(".yaml",),
        )

    catalog_python = (repo_root / "config/profiles/python.yaml").read_text(encoding="utf-8")
    local_profiles = project_dir / ".sandbox/profiles"
    local_profiles.mkdir(parents=True)
    (local_profiles / "python.yaml").write_text(catalog_python, encoding="utf-8")
    with pytest.raises(ConfigError, match="shadows catalog profile"):
        compose_profiles(repo_root, ["python"], [], [], project_root=project_dir)

    (local_profiles / "local-extra.yaml").write_text(
        "schema_version: 1\n"
        "extends: [base]\n"
        "sbx:\n"
        "  policy:\n"
        "    allow:\n"
        "      network:\n"
        "        - destination: extra.example.com:443\n",
        encoding="utf-8",
    )
    composed = compose_profiles(repo_root, ["local-extra"], [], [], project_root=project_dir)
    assert [rule.destination for rule in composed.allows] == ["extra.example.com:443"]

    local_templates = project_dir / ".sandbox/templates"
    local_templates.mkdir(parents=True)
    (local_templates / "local-python.yaml").write_text(
        "schema_version: 1\nextends: [python]\npackages:\n  apt: [sqlite3]\n",
        encoding="utf-8",
    )
    chain = resolve_template(repo_root, "local-python", project_root=project_dir)
    assert chain.order == ["base", "python", "local-python"]
    assert "sqlite3" in chain.packages
    (local_templates / "base.yaml").write_text("schema_version: 1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="shadows catalog template"):
        resolve_template(repo_root, "base", project_root=project_dir)


def test_project_local_opencode_fragment_and_reference_rules(
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = _project_dir(tmp_path)
    scaffold_project(project_dir, catalog_root=repo_root)
    fragments = project_dir / ".sandbox/opencode"
    fragments.mkdir(parents=True)
    (fragments / "project.json").write_text(
        json.dumps({"customVendorProperty": {"enabled": True}}),
        encoding="utf-8",
    )
    _edit_manifest(
        project_dir,
        lambda data: data["opencode"]["files"].append("opencode/project.json"),
    )
    loaded = repository(repo_root).project(None, project_root=project_dir)
    assert loaded.inference.local is not None
    endpoint = scaffold_domain.DEFAULT_LOCAL_ENDPOINT
    composed = compose_opencode_config(
        repo_root,
        loaded.opencode.files,
        local_endpoint=endpoint,
        inference_mode="local-only",
        project_root=project_dir,
        variables={variables.LOCAL_ENDPOINT_VAR: endpoint},
    )
    assert composed["customVendorProperty"] == {"enabled": True}

    _edit_manifest(
        project_dir,
        lambda data: data["opencode"]["files"].append("secrets/project.json"),
    )
    with pytest.raises(ConfigError, match=r"\.sandbox/opencode"):
        repository(repo_root).project(None, project_root=project_dir)


def test_app_reads_process_argv(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["sandboxspec", "--help"])
    assert app_main() == 0
    assert "usage: sandboxspec" in capsys.readouterr().out


def test_scaffold_refuses_overwrite_and_cli_init(
    repo_root: Path, tmp_path: Path, monkeypatch, capsys
) -> None:
    project_dir = tmp_path / "go-service"
    project_dir.mkdir()
    (project_dir / "go.mod").write_text("module example.com/go-service\n", encoding="utf-8")
    monkeypatch.chdir(project_dir)
    assert app_main(["init"]) == 0
    output = capsys.readouterr().out
    assert "Initialized project-owned sandbox config for go-service" in output
    loaded = repository(repo_root).project(None, project_root=project_dir)
    assert loaded.template == "golang"
    with pytest.raises(ConflictError, match="already initialized"):
        scaffold_project(project_dir, catalog_root=repo_root)


def test_receipt_provenance_blocks_cross_project_name_reuse(
    repo_root: Path, tmp_path: Path
) -> None:
    first = _project_dir(tmp_path / "one", "shared-name")
    second = tmp_path / "two" / "shared-name"
    second.mkdir(parents=True)
    scaffold_project(first, catalog_root=repo_root)
    scaffold_project(second, catalog_root=repo_root)
    state = StateStore(tmp_path / "state")
    context = load_project_context(
        "shared-name",
        root=repo_root,
        state=state,
        runner=_runner(),
        project_root=first,
    )
    write_receipt(
        context,
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=None,
        status="commissioned",
    )
    with pytest.raises(ConflictError, match="already recorded for another project root"):
        load_project_context(
            "shared-name",
            root=repo_root,
            state=state,
            runner=_runner(),
            project_root=second,
        )
