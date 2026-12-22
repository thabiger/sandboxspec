from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from sandboxspec.adapters.catalog_repository import workspace_manifest_path
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import variables
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.scaffold import DEFAULT_LOCAL_ENDPOINT
from tests.fake_runner import FakeRunner, result
from tests.support import (
    load_project_context,
    project_config_hashes,
    provision_plan,
    repository,
    scaffold_project,
)


def _runner() -> FakeRunner:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout="ENVIRONMENT\n  Name: var-project\n")
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": []}))
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        return result(argv)

    return FakeRunner(handler)


def _scaffolded_project(
    repo_root: Path,
    tmp_path: Path,
    *,
    name: str = "var-project",
    endpoint: str = "${LLM_ENDPOINT}",
    inference_mode: str = "local-only",
) -> Path:
    directory = tmp_path / name
    directory.mkdir()
    (directory / "pyproject.toml").write_text("[project]\nname = 'var-project'\n", encoding="utf-8")
    scaffold_project(
        directory,
        catalog_root=repo_root,
        inference_mode=inference_mode,
        local_endpoint=endpoint if inference_mode == "local-only" else None,
    )
    return directory


def _set_env(project_dir: Path, name: str, values: dict[str, str]) -> None:
    path = project_dir / f".sandbox/{name}.sbxenv.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["env"] = values
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def _context(repo_root: Path, project_dir: Path, tmp_path: Path):
    return load_project_context(
        None,
        root=repo_root,
        state=StateStore(tmp_path / "state"),
        runner=_runner(),
        project_root=project_dir,
    )


def test_project_endpoint_resolved_from_sbxenv_env(repo_root: Path, tmp_path: Path) -> None:
    project_dir = _scaffolded_project(repo_root, tmp_path)
    endpoint = "http://127.0.0.1:11435/v1"
    _set_env(project_dir, "var-project", {"LLM_ENDPOINT": endpoint})

    context = _context(repo_root, project_dir, tmp_path)
    assert context.local_endpoint == endpoint
    assert context.project.inference.local is not None
    assert context.project.inference.local.endpoint == endpoint
    assert context.opencode_config["providers"]["local"]["settings"]["baseURL"] == endpoint
    assert any(rule.destination == "127.0.0.1:11435" for rule in context.composed.allows)
    assert context.security_issues == []
    resolution = context.variable_resolutions["project.inference.local.endpoint"]
    assert resolution.template == "${LLM_ENDPOINT}"
    assert resolution.resolved == endpoint

    plan = provision_plan(context)
    assert "template: ${LLM_ENDPOINT}" in plan.body
    assert endpoint in plan.body
    assert "Resolved sbxenv variables:" in plan.body


def test_default_scaffold_seeds_endpoint_variable_and_plans(
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = tmp_path / "seeded-var"
    project_dir.mkdir()
    (project_dir / "pyproject.toml").write_text(
        "[project]\nname = 'seeded-var'\n", encoding="utf-8"
    )
    created = scaffold_project(project_dir, catalog_root=repo_root)
    assert created.local_endpoint == "${LLM_ENDPOINT}"
    assert created.unseeded_variables == ()
    env_path = project_dir / ".sandbox/seeded-var.sbxenv.yaml"
    env_data = yaml.safe_load(env_path.read_text(encoding="utf-8"))
    assert env_data["env"] == {"LLM_ENDPOINT": DEFAULT_LOCAL_ENDPOINT}

    context = _context(repo_root, project_dir, tmp_path)
    assert context.local_endpoint == DEFAULT_LOCAL_ENDPOINT
    resolution = context.variable_resolutions["project.inference.local.endpoint"]
    assert resolution.template == "${LLM_ENDPOINT}"
    assert resolution.resolved == DEFAULT_LOCAL_ENDPOINT
    plan = provision_plan(context)
    assert "template: ${LLM_ENDPOINT}" in plan.body
    assert DEFAULT_LOCAL_ENDPOINT in plan.body


def test_undefined_endpoint_variable_fails_closed(repo_root: Path, tmp_path: Path) -> None:
    project_dir = _scaffolded_project(
        repo_root, tmp_path, name="missing-var", endpoint="${MISSING_ENDPOINT}"
    )
    with pytest.raises(ConfigError, match="undefined variable: MISSING_ENDPOINT"):
        _context(repo_root, project_dir, tmp_path)


def test_sbxenv_variable_change_changes_plan_and_hashes(repo_root: Path, tmp_path: Path) -> None:
    project_dir = _scaffolded_project(repo_root, tmp_path, name="drift-project")
    _set_env(project_dir, "drift-project", {"LLM_ENDPOINT": "http://127.0.0.1:11435/v1"})
    first = _context(repo_root, project_dir, tmp_path)
    first_plan = provision_plan(first)
    first_hashes = project_config_hashes(first)

    _set_env(project_dir, "drift-project", {"LLM_ENDPOINT": "http://127.0.0.1:11436/v1"})
    second = _context(repo_root, project_dir, tmp_path)
    second_plan = provision_plan(second)
    second_hashes = project_config_hashes(second)
    assert second.local_endpoint == "http://127.0.0.1:11436/v1"
    assert first_plan.digest != second_plan.digest
    assert first_hashes["environment"] != second_hashes["environment"]
    assert first_hashes["network"] != second_hashes["network"]
    assert first_hashes["opencode"] != second_hashes["opencode"]


def test_profile_destination_variable_resolution_and_invalidation(
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = _scaffolded_project(repo_root, tmp_path, name="profile-vars")
    profile_path = project_dir / ".sandbox/profiles/extra.yaml"
    profile_path.parent.mkdir(parents=True)
    profile_path.write_text(
        "schema_version: 1\n"
        "description: Variable endpoint\n"
        "sbx:\n"
        "  policy:\n"
        "    allow:\n"
        "      network:\n"
        '        - destination: "${EXTRA_HOST}:443"\n'
        "          reason: Test endpoint\n",
        encoding="utf-8",
    )
    manifest_path = workspace_manifest_path(project_dir)
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    manifest["network"]["profiles"].append("extra")
    manifest_path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    _set_env(
        project_dir,
        "profile-vars",
        {"LLM_ENDPOINT": "http://127.0.0.1:11434/v1", "EXTRA_HOST": "extra.example.com"},
    )
    context = _context(repo_root, project_dir, tmp_path)
    assert any(rule.destination == "extra.example.com:443" for rule in context.composed.allows)
    assert any(
        resolution.template == "${EXTRA_HOST}:443" for _, resolution in context.composed.resolutions
    )
    plan = provision_plan(context)
    assert "${EXTRA_HOST}:443" in plan.body
    assert "extra.example.com:443" in plan.body

    _set_env(
        project_dir,
        "profile-vars",
        {"LLM_ENDPOINT": "http://127.0.0.1:11434/v1", "EXTRA_HOST": "*"},
    )
    with pytest.raises(ConfigError, match="wildcard"):
        _context(repo_root, project_dir, tmp_path)

    _set_env(
        project_dir,
        "profile-vars",
        {"LLM_ENDPOINT": "http://127.0.0.1:11434/v1", "EXTRA_HOST": "bad host"},
    )
    with pytest.raises(ConfigError, match="whitespace"):
        _context(repo_root, project_dir, tmp_path)


def test_hosted_project_loads_without_local_endpoint(repo_root: Path, tmp_path: Path) -> None:
    project_dir = _scaffolded_project(
        repo_root, tmp_path, name="hosted-project", inference_mode="hosted"
    )
    context = _context(repo_root, project_dir, tmp_path)
    assert context.local_endpoint is None
    assert context.project.inference.mode == "hosted"
    assert context.project.inference.allow_hosted_data_transfer is True
    assert context.security_issues == []
    plan = provision_plan(context)
    assert "mode: hosted" in plan.body
    assert "local endpoint: (not configured)" in plan.body


def test_local_only_requires_local_endpoint_in_manifest(repo_root: Path, tmp_path: Path) -> None:
    directory = tmp_path / "no-endpoint"
    directory.mkdir()
    scaffold_project(directory, catalog_root=repo_root)
    manifest_path = workspace_manifest_path(directory)
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    del manifest["inference"]["local"]
    manifest_path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    with pytest.raises(ConfigError, match=r"inference.local.endpoint is required for local-only"):
        repository(repo_root).project(None, project_root=directory)


def test_local_endpoint_supports_hosted_path_but_security_blocks_hosted_target(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    project_dir = _scaffolded_project(repo_root, tmp_path, name="hosted-target")
    _set_env(project_dir, "hosted-target", {"LLM_ENDPOINT": "https://api.openai.com/v1"})
    context = _context(repo_root, project_dir, tmp_path)
    assert any(
        issue.code == "S11"
        and "local endpoint targets hosted inference host api.openai.com" in issue.message
        for issue in context.security_issues
    )


def test_reserved_env_name_rejected_during_context_load(repo_root: Path, tmp_path: Path) -> None:
    project_dir = _scaffolded_project(repo_root, tmp_path, name="reserved-var")
    _set_env(
        project_dir,
        "reserved-var",
        {
            "LLM_ENDPOINT": "http://127.0.0.1:11434/v1",
            variables.LOCAL_ENDPOINT_VAR: "http://evil.example:1/v1",
        },
    )
    with pytest.raises(ConfigError, match="reserved variable name"):
        _context(repo_root, project_dir, tmp_path)
