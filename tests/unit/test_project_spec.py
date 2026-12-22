from __future__ import annotations

import ast
import json
import re
import shutil
import sys
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from typing import Any
from urllib.parse import ParseResult, urlparse

import pytest
import yaml

from sandboxspec import config
from sandboxspec.adapters import config_files
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain.catalog import ProfileRuleSpec
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.project import (
    BackupSpec,
    EnvironmentSpec,
    InferenceSpec,
    LocalInferenceSpec,
    NetworkSpec,
    OpencodeSpec,
    ProjectSecuritySpec,
    ProjectSpec,
    SecretsSpec,
    WorkspaceContract,
    WorkspaceGitSpec,
)
from sandboxspec.services.project_context import opencode_json, recreation_reasons
from tests.fake_runner import FakeRunner, result
from tests.support import (
    load_project_context,
    project_config_hashes,
    provision_plan,
    repository,
    write_receipt,
)

_MISSING = object()
_DOMAIN_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"


def _manifest() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "name": "spec-project",
        "environment": {
            "files": ["catalog:environments/base.sbxenv.yaml"],
        },
        "template": "base",
        "network": {
            "profiles": ["base"],
            "additional_profiles": ["os-packages"],
            "allow": [{"destination": "pypi.org:443", "reason": "PyPI"}],
            "deny": [{"destination": "*.example.com:443"}],
        },
        "workspace": {
            "mount": "none",
            "directory": "/home/agent/workspace/spec-project",
            "git": {"mode": "init", "branch": "main"},
        },
        "opencode": {
            "files": ["catalog:opencode/base.json"],
            "connection": "managed-server",
            "host_port": 49375,
        },
        "inference": {
            "mode": "local-only",
            "allow_hosted_data_transfer": False,
            "local": {
                "endpoint": "http://127.0.0.1:11434/v1",
                "model_id": "qwen",
            },
        },
        "secrets": {"references": ["local-gateway-example"]},
        "backup": {"sessions": False, "databases": ["analytics"]},
        "security": {"mode": "warn"},
    }


def _expected_manifest_dict() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "name": "spec-project",
        "environment": {"files": ["catalog:environments/base.sbxenv.yaml"]},
        "template": "base",
        "network": {
            "profiles": ["base", "os-packages"],
            "allow": [{"destination": "pypi.org:443", "reason": "PyPI"}],
            "deny": [{"destination": "*.example.com:443"}],
        },
        "workspace": {
            "mount": "none",
            "directory": "/home/agent/workspace/spec-project",
            "git": {"mode": "init", "branch": "main", "remote": None},
        },
        "opencode": {
            "files": ["catalog:opencode/base.json"],
            "connection": "managed-server",
            "host_port": 49375,
        },
        "inference": {
            "mode": "local-only",
            "allow_hosted_data_transfer": False,
            "local": {
                "endpoint": "http://127.0.0.1:11434/v1",
                "model_id": "qwen",
            },
        },
        "secrets": {"references": ["local-gateway-example"]},
        "backup": {"sessions": False, "databases": ["analytics"]},
        "security": {"mode": "warn"},
    }


def _write_yaml(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def _project_root(
    tmp_path: Path,
    manifest: dict[str, Any] | None = None,
    *,
    directory_name: str = "spec-project",
) -> Path:
    project_dir = tmp_path / directory_name
    project_dir.mkdir()
    _write_yaml(
        project_dir / ".sandbox/sandbox.yaml",
        _manifest() if manifest is None else manifest,
    )
    return project_dir


def _mutate_manifest(project_dir: Path, *operations: tuple[tuple[str, ...], object]) -> None:
    path = project_dir / ".sandbox/sandbox.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    for keys, value in operations:
        target = data
        for key in keys[:-1]:
            target = target[key]
        if value is _MISSING:
            del target[keys[-1]]
        else:
            target[keys[-1]] = value
    _write_yaml(path, data)


def _canonical_spec() -> ProjectSpec:
    return ProjectSpec(
        schema_version=1,
        name="spec-project",
        environment=EnvironmentSpec(files=("catalog:environments/base.sbxenv.yaml",)),
        template="base",
        network=NetworkSpec(
            profiles=("base", "os-packages"),
            allow=(_allow_rule("pypi.org:443", reason="PyPI"),),
            deny=(_deny_rule("*.example.com:443"),),
        ),
        workspace=WorkspaceContract(
            mount="none",
            directory="/home/agent/workspace/spec-project",
            git=WorkspaceGitSpec(mode="init", branch="main"),
        ),
        opencode=OpencodeSpec(
            files=("catalog:opencode/base.json",),
            connection="managed-server",
            host_port=49375,
        ),
        inference=InferenceSpec(
            mode="local-only",
            allow_hosted_data_transfer=False,
            local=LocalInferenceSpec(
                endpoint="http://127.0.0.1:11434/v1",
                model_id="qwen",
            ),
        ),
        secrets=SecretsSpec(references=("local-gateway-example",)),
        backup=BackupSpec(sessions=False, databases=("analytics",)),
        security=ProjectSecuritySpec(mode="warn"),
    )


def _allow_rule(destination: str, *, reason: str | None = None) -> ProfileRuleSpec:
    return ProfileRuleSpec(destination=destination, decision="allow", reason=reason)


def _deny_rule(destination: str, *, reason: str | None = None) -> ProfileRuleSpec:
    return ProfileRuleSpec(destination=destination, decision="deny", reason=reason)


def _module_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
            modules.update(
                f"{node.module}.{alias.name}" for alias in node.names if alias.name != "*"
            )
    return modules


def test_project_spec_roundtrip_equality_and_legacy_shape(repo_root: Path, tmp_path: Path) -> None:
    project_dir = _project_root(tmp_path)
    loaded = repository(repo_root).project(None, project_root=project_dir)
    expected = _expected_manifest_dict()

    assert loaded == _canonical_spec()
    assert loaded == repository(repo_root).project(None, project_root=project_dir)
    assert loaded.to_dict() == expected
    assert json.dumps(loaded.to_dict()) == json.dumps(expected)
    assert loaded.environment.files == ("catalog:environments/base.sbxenv.yaml",)
    assert loaded.network.profiles == ("base", "os-packages")
    assert loaded.workspace.git.remote is None
    assert loaded.opencode.files == ("catalog:opencode/base.json",)
    assert loaded.backup.databases == ("analytics",)

    payload = loaded.to_dict()
    payload["network"]["profiles"].append("mutated")
    payload["workspace"]["git"]["branch"] = "other"
    assert loaded.network.profiles == ("base", "os-packages")
    assert loaded.workspace.git.branch == "main"


def test_project_spec_models_are_frozen(repo_root: Path, tmp_path: Path) -> None:
    loaded = repository(repo_root).project(None, project_root=_project_root(tmp_path))
    with pytest.raises(FrozenInstanceError):
        loaded.name = "other"
    with pytest.raises(FrozenInstanceError):
        loaded.network.profiles = ()
    with pytest.raises(FrozenInstanceError):
        loaded.workspace.git.mode = "empty"
    with pytest.raises(FrozenInstanceError):
        loaded.inference.mode = "hosted"
    assert loaded.inference.local is not None
    with pytest.raises(FrozenInstanceError):
        loaded.inference.local.endpoint = "http://127.0.0.1:9999/v1"
    with pytest.raises(FrozenInstanceError):
        loaded.backup.sessions = True
    with pytest.raises(FrozenInstanceError):
        loaded.security.mode = "enforced"


def test_legacy_demo_api_to_dict_matches_legacy_manifest_shape(repo_root: Path) -> None:
    loaded = repository(repo_root).project("demo-api")
    expected = {
        "schema_version": 1,
        "name": "demo-api",
        "environment": {
            "files": [
                "config/environments/base.sbxenv.yaml",
                "config/environments/python.sbxenv.yaml",
                "projects/demo-api.sbxenv.yaml",
            ]
        },
        "template": "python",
        "network": {
            "profiles": [
                "base",
                "os-packages",
                "python",
                "containers",
                "vscode",
                "opencode",
                "local-llm",
                "local-only",
            ],
            "allow": [],
            "deny": [],
        },
        "workspace": {
            "mount": "none",
            "directory": "/home/agent/workspace/demo-api",
            "git": {"mode": "init", "branch": "main", "remote": None},
        },
        "opencode": {
            "files": [
                "config/opencode/base.json",
                "config/opencode/local.json",
            ],
            "connection": "desktop-ssh",
            "host_port": 49375,
        },
        "inference": {
            "mode": "local-only",
            "allow_hosted_data_transfer": False,
            "local": {
                "endpoint": "http://127.0.0.1:11434/v1",
                "model_id": None,
            },
        },
        "secrets": {"references": []},
        "backup": {"sessions": True, "databases": []},
        "security": {"mode": "enforced"},
    }
    assert loaded.security.mode == "enforced"
    assert loaded.to_dict() == expected
    assert json.dumps(loaded.to_dict()) == json.dumps(expected)


@pytest.mark.parametrize(
    ("factory", "message"),
    [
        pytest.param(
            lambda: WorkspaceContract(mount="other", directory="/home/agent/ws"),
            "project.workspace.mount must be one of: host, none",
            id="workspace-mount",
        ),
        pytest.param(
            lambda: WorkspaceContract(mount="none", directory="relative", git=WorkspaceGitSpec()),
            "project.workspace.directory must be a safe absolute guest path: 'relative'",
            id="workspace-guest-path",
        ),
        pytest.param(
            lambda: WorkspaceContract(mount="none", directory="/var/ws", git=WorkspaceGitSpec()),
            "project.workspace.directory must be beneath /home/agent",
            id="workspace-guest-prefix",
        ),
        pytest.param(
            lambda: WorkspaceContract(mount="none", directory="/home/agent/ws", git=object()),
            "project.workspace.git must be a mapping",
            id="workspace-git-type",
        ),
        pytest.param(
            lambda: WorkspaceContract(
                mount="host",
                directory="/srv/project",
                git=WorkspaceGitSpec(mode="init"),
            ),
            "project.workspace.git.mode must be one of: existing",
            id="workspace-host-git-mode",
        ),
        pytest.param(
            lambda: WorkspaceGitSpec(mode="bogus"),
            "project.workspace.git.mode must be one of: clone, empty, existing, init",
            id="git-mode",
        ),
        pytest.param(
            lambda: WorkspaceGitSpec(branch="../main"),
            "project.workspace.git.branch is not a safe branch name",
            id="git-branch",
        ),
        pytest.param(
            lambda: WorkspaceGitSpec(remote="http://example.com/repo.git"),
            "project.workspace.git.remote must be an HTTPS URL",
            id="git-remote-scheme",
        ),
        pytest.param(
            lambda: WorkspaceGitSpec(remote="https://user:pass@example.com/repo.git"),
            "project.workspace.git.remote must not embed credentials",
            id="git-remote-credentials",
        ),
        pytest.param(
            lambda: EnvironmentSpec(files=()),
            "project.environment.files may not be empty",
            id="environment-empty",
        ),
        pytest.param(
            lambda: EnvironmentSpec(files=("bad.yaml",)),
            "native environment files must end with .sbxenv.yaml: bad.yaml",
            id="environment-suffix",
        ),
        pytest.param(
            lambda: EnvironmentSpec(files=("a.sbxenv.yaml", "a.sbxenv.yaml")),
            "project.environment.files contains duplicates",
            id="environment-duplicates",
        ),
        pytest.param(
            lambda: NetworkSpec(profiles=("Bad",)),
            "invalid profile name: 'Bad'",
            id="network-profile-name",
        ),
        pytest.param(
            lambda: NetworkSpec(profiles=("base", "base")),
            "project network profiles contain duplicates",
            id="network-profile-duplicates",
        ),
        pytest.param(
            lambda: NetworkSpec(allow=(_deny_rule("pypi.org:443"),)),
            "project.network.allow contains a rule with a different decision",
            id="network-rule-decision",
        ),
        pytest.param(
            lambda: NetworkSpec(allow=({"destination": "pypi.org:443"},)),
            "project.network.allow must contain validated network rules",
            id="network-rule-type",
        ),
        pytest.param(
            lambda: OpencodeSpec(files=(), connection="managed-server"),
            "project.opencode.files may not be empty",
            id="opencode-empty",
        ),
        pytest.param(
            lambda: OpencodeSpec(files=("a.json",), connection="bogus"),
            "project.opencode.connection must be one of: desktop-ssh, managed-server",
            id="opencode-connection",
        ),
        pytest.param(
            lambda: OpencodeSpec(files=("a.json",), connection="managed-server", host_port=70000),
            "project.opencode.host_port must be between 1 and 65535",
            id="opencode-port",
        ),
        pytest.param(
            lambda: LocalInferenceSpec(endpoint="ftp://example.com"),
            "project.inference.local.endpoint must be an absolute http(s) URL",
            id="local-endpoint-scheme",
        ),
        pytest.param(
            lambda: LocalInferenceSpec(endpoint="http://user:pass@example.com/v1"),
            "project.inference.local.endpoint must not embed credentials",
            id="local-endpoint-credentials",
        ),
        pytest.param(
            lambda: LocalInferenceSpec(endpoint="http://example.com:notaport/v1"),
            "project.inference.local.endpoint has an invalid port: "
            "Port could not be cast to integer value as 'notaport'",
            id="local-endpoint-port",
        ),
        pytest.param(
            lambda: InferenceSpec(mode="local-only"),
            "project.inference.local.endpoint is required for local-only inference",
            id="inference-local-required",
        ),
        pytest.param(
            lambda: InferenceSpec(
                mode="local-only",
                allow_hosted_data_transfer=True,
                local=LocalInferenceSpec(endpoint="http://127.0.0.1:11434/v1"),
            ),
            "local-only inference may not allow hosted data transfer",
            id="inference-local-consent",
        ),
        pytest.param(
            lambda: InferenceSpec(mode="hosted"),
            "hosted inference requires allow_hosted_data_transfer: true",
            id="inference-hosted-consent",
        ),
        pytest.param(
            lambda: InferenceSpec(mode="local-only", local={"endpoint": "x"}),
            "project.inference.local must be a mapping",
            id="inference-local-type",
        ),
        pytest.param(
            lambda: SecretsSpec(references=("",)),
            "project.secrets.references[0] may not be empty",
            id="secrets-empty-reference",
        ),
        pytest.param(
            lambda: BackupSpec(sessions="yes"),
            "project.backup.sessions must be a boolean",
            id="backup-sessions",
        ),
        pytest.param(
            lambda: BackupSpec(databases=("ok", 3)),
            "project.backup.databases[1] must be a string",
            id="backup-database-type",
        ),
        pytest.param(
            lambda: ProjectSecuritySpec(mode="strict"),
            "project.security.mode must be one of: enforced, warn",
            id="security-mode",
        ),
    ],
)
def test_component_constructor_invariants(factory, message: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        factory()
    assert str(excinfo.value) == message


def test_project_spec_constructor_invariants() -> None:
    canonical = _canonical_spec()
    with pytest.raises(ConfigError, match=r"project\.schema_version must be 1"):
        replace(canonical, schema_version=2)
    with pytest.raises(ConfigError, match=r"project\.name does not match"):
        replace(canonical, name="Bad_Name")
    with pytest.raises(ConfigError, match=r"project\.template is not a valid template name"):
        replace(canonical, template="Bad")
    with pytest.raises(ConfigError, match=r"project\.security must be a mapping"):
        replace(canonical, security={"mode": "enforced"})
    with pytest.raises(ConfigError, match=r"project\.environment must be a mapping"):
        replace(canonical, environment={})


def _expected_port_error(parsed: ParseResult) -> str | None:
    try:
        _ = parsed.port
    except ValueError as exc:
        return f"project.inference.local.endpoint has an invalid port: {exc}"
    return None


def _expected_local_endpoint_error(endpoint: str) -> str | None:
    where = "project.inference.local.endpoint"
    try:
        parsed = urlparse(endpoint)
    except ValueError as exc:
        return f"{where} is not a valid URL: {exc}"
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return f"{where} must be an absolute http(s) URL"
    if parsed.username or parsed.password:
        return f"{where} must not embed credentials"
    return _expected_port_error(parsed)


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://127.0.0.1:11434/v1",
        "https://example.com/v1",
        "http://[::1]:11434/v1",
        "HTTP://Example.COM:443/v1",
        "http://example.com:080/v1",
        "http://example.com:\t80/v1",
        " http://example.com/v1",
        "http://example.com/v1 ",
        "ftp://example.com/v1",
        "example.com/v1",
        "http://user:pass@example.com/v1",
        "http://user@example.com/v1",
        "http://example.com:notaport/v1",
        "http://example.com:+80/v1",
        "http://example.com:65536/v1",
        "http://example.com:-1/v1",
        "http://example.com: 80/v1",
        "http://example.com:\uff18\uff10/v1",
        "http://example.com:\u0668\u0660/v1",
        "http://[::1]junk:80/v1",
        "http://[127.0.0.1]/v1",
        "http://[not-ip]/v1",
        "http://example.com]/v1",
        "http://example.com]:80/v1",
        "http://::1/v1",
    ],
)
def test_local_inference_endpoint_validation_matches_stdlib_urlparse(endpoint: str) -> None:
    expected_error = _expected_local_endpoint_error(endpoint)
    if expected_error is None:
        spec = LocalInferenceSpec(endpoint=endpoint)
        assert spec.endpoint == endpoint
        assert replace(spec, endpoint=endpoint).endpoint == endpoint
        return
    with pytest.raises(ConfigError) as excinfo:
        LocalInferenceSpec(endpoint=endpoint)
    assert str(excinfo.value) == expected_error


def _expected_git_remote_outcome(remote: str) -> tuple[str, str | None]:
    where = "project.workspace.git.remote"
    try:
        parsed = urlparse(remote)
    except ValueError as exc:
        return "value_error", str(exc)
    if parsed.scheme != "https" or not parsed.hostname:
        return "config_error", f"{where} must be an HTTPS URL"
    if parsed.username or parsed.password:
        return "config_error", f"{where} must not embed credentials"
    return "ok", None


@pytest.mark.parametrize(
    "remote",
    [
        "https://example.com/repo.git",
        "https://example.com:8443/repo.git",
        "https://example.com:notaport/repo.git",
        "https://example.com:+443/repo.git",
        "https://[::1]/repo.git",
        "https://[::1]:443/repo.git",
        " https://example.com/repo.git",
        "http://example.com/repo.git",
        "https:///repo.git",
        "https://user:pass@example.com/repo.git",
        "https://user@example.com/repo.git",
        "https://[127.0.0.1]/repo.git",
        "https://[not-ip]/repo.git",
        "https://[::1]junk:80/repo.git",
        "https://example.com]/repo.git",
    ],
)
def test_git_remote_validation_matches_stdlib_urlparse(remote: str) -> None:
    kind, message = _expected_git_remote_outcome(remote)
    if kind == "ok":
        spec = WorkspaceGitSpec(remote=remote)
        assert spec.remote == remote
        assert replace(spec, remote=remote).remote == remote
        return
    if kind == "config_error":
        with pytest.raises(ConfigError) as excinfo:
            WorkspaceGitSpec(remote=remote)
        assert str(excinfo.value) == message
        return
    assert message is not None
    with pytest.raises(ValueError, match=re.escape(message)) as excinfo:
        WorkspaceGitSpec(remote=remote)
    assert str(excinfo.value) == message


@pytest.mark.parametrize(
    ("directory", "message"),
    [
        (
            "relative/project",
            "project.workspace.directory must be an absolute host path: 'relative/project'",
        ),
        (
            "/",
            "project.workspace.mount: host may not mount the filesystem root or home directory",
        ),
        (
            str(Path.home().resolve()),
            "project.workspace.mount: host may not mount the filesystem root or home directory",
        ),
    ],
)
def test_workspace_contract_host_rejects_unsafe_directories(directory: str, message: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        WorkspaceContract(
            mount="host",
            directory=directory,
            git=WorkspaceGitSpec(mode="existing"),
        )
    assert str(excinfo.value) == message


def test_workspace_contract_host_accepts_absolute_project_root(tmp_path: Path) -> None:
    project_root = (tmp_path / "host-project").resolve()
    project_root.mkdir()
    contract = WorkspaceContract(
        mount="host",
        directory=str(project_root),
        git=WorkspaceGitSpec(mode="existing"),
    )
    assert contract.mount == "host"
    assert contract.directory == str(project_root)


def test_hosted_inference_to_dict_keeps_legacy_null_local_shape() -> None:
    inference = InferenceSpec(mode="hosted", allow_hosted_data_transfer=True)
    assert inference.to_dict() == {
        "mode": "hosted",
        "allow_hosted_data_transfer": True,
        "local": None,
    }


def test_hosted_inference_manifest_roundtrips_with_null_local(
    repo_root: Path, tmp_path: Path
) -> None:
    manifest = _manifest()
    manifest["inference"] = {"mode": "hosted", "allow_hosted_data_transfer": True}
    loaded = repository(repo_root).project(None, project_root=_project_root(tmp_path, manifest))
    assert loaded.inference.to_dict() == {
        "mode": "hosted",
        "allow_hosted_data_transfer": True,
        "local": None,
    }


@pytest.mark.parametrize(
    ("operations", "message"),
    [
        pytest.param(
            ((("extra",), "x"),),
            "unsupported keys in project spec-project: extra",
            id="project-keys",
        ),
        pytest.param(
            ((("security", "extra"), "x"),),
            "unsupported keys in project.security: extra",
            id="security-keys",
        ),
        pytest.param(
            ((("workspace", "git", "extra"), "x"),),
            "unsupported keys in project.workspace.git: extra",
            id="workspace-git-keys",
        ),
        pytest.param(
            ((("inference", "local", "extra"), "x"),),
            "unsupported keys in project.inference.local: extra",
            id="inference-local-keys",
        ),
        pytest.param(
            ((("backup", "extra"), "x"),),
            "unsupported keys in project.backup: extra",
            id="backup-keys",
        ),
        pytest.param(
            ((("schema_version",), 2),),
            "project.schema_version must be 1",
            id="schema-version",
        ),
        pytest.param(
            ((("security",), None),),
            "project.security must be a mapping",
            id="security-type",
        ),
        pytest.param(
            ((("security", "mode"), "strict"),),
            "project.security.mode must be one of: enforced, warn",
            id="security-mode",
        ),
        pytest.param(
            ((("template",), "Bad"),),
            "project.template is not a valid template name",
            id="template-name",
        ),
        pytest.param(
            ((("environment", "files"), []),),
            "project.environment.files may not be empty",
            id="environment-empty",
        ),
        pytest.param(
            (
                (
                    ("environment", "files"),
                    [
                        "catalog:environments/base.sbxenv.yaml",
                        "catalog:environments/base.sbxenv.yaml",
                    ],
                ),
            ),
            "project.environment.files contains duplicates",
            id="environment-duplicates",
        ),
        pytest.param(
            ((("environment", "files"), ["../outside.sbxenv.yaml"]),),
            "configuration path may not contain '..': ../outside.sbxenv.yaml",
            id="environment-escape",
        ),
        pytest.param(
            ((("network", "profiles"), ["Bad"]),),
            "invalid profile name: 'Bad'",
            id="network-profile-name",
        ),
        pytest.param(
            ((("network", "additional_profiles"), ["base"]),),
            "project network profiles contain duplicates",
            id="network-profile-duplicates",
        ),
        pytest.param(
            ((("network", "allow"), [{"destination": "*.example.com:443"}]),),
            "project.network.allow[0].destination broad wildcard allow rules are forbidden",
            id="network-allow-wildcard",
        ),
        pytest.param(
            ((("workspace", "mount"), "host"),),
            "project.workspace.directory must be omitted when project.workspace.mount is host; "
            "the workspace path is the resolved project root",
            id="host-mount-directory",
        ),
        pytest.param(
            (
                (("workspace", "mount"), "host"),
                (("workspace", "git", "mode"), "init"),
                (("workspace", "directory"), _MISSING),
            ),
            "project.workspace.git.mode must be one of: existing",
            id="host-mount-git-mode",
        ),
        pytest.param(
            ((("workspace", "git", "branch"), "../main"),),
            "project.workspace.git.branch is not a safe branch name",
            id="git-branch",
        ),
        pytest.param(
            ((("workspace", "git", "remote"), "http://example.com/repo.git"),),
            "project.workspace.git.remote must be an HTTPS URL",
            id="git-remote-scheme",
        ),
        pytest.param(
            (
                (
                    ("workspace", "git", "remote"),
                    "https://user:pass@example.com/repo.git",
                ),
            ),
            "project.workspace.git.remote must not embed credentials",
            id="git-remote-credentials",
        ),
        pytest.param(
            ((("opencode", "files"), []),),
            "project.opencode.files may not be empty",
            id="opencode-empty",
        ),
        pytest.param(
            ((("opencode", "files"), ["config/opencode/base.json"]),),
            "project-local opencode files must live under .sandbox/opencode/",
            id="opencode-project-prefix",
        ),
        pytest.param(
            ((("opencode", "files"), ["catalog:config/opencode/base.json"]),),
            "catalog opencode files must live under config/opencode/",
            id="opencode-catalog-prefix",
        ),
        pytest.param(
            ((("opencode", "connection"), "bogus"),),
            "project.opencode.connection must be one of: desktop-ssh, managed-server",
            id="opencode-connection",
        ),
        pytest.param(
            ((("opencode", "host_port"), 0),),
            "project.opencode.host_port must be between 1 and 65535",
            id="opencode-port",
        ),
        pytest.param(
            ((("inference", "mode"), "hosted"),),
            "hosted inference requires allow_hosted_data_transfer: true",
            id="inference-hosted-consent",
        ),
        pytest.param(
            ((("inference", "allow_hosted_data_transfer"), True),),
            "local-only inference may not allow hosted data transfer",
            id="inference-local-consent",
        ),
        pytest.param(
            ((("inference", "local"), _MISSING),),
            "project.inference.local.endpoint is required for local-only inference",
            id="inference-local-required",
        ),
        pytest.param(
            ((("inference", "local", "endpoint"), _MISSING),),
            "project.inference.local.endpoint is required",
            id="inference-endpoint-required",
        ),
        pytest.param(
            (
                (
                    ("inference", "local", "endpoint"),
                    "http://user:pass@127.0.0.1:11434/v1",
                ),
            ),
            "project.inference.local.endpoint must not embed credentials",
            id="inference-endpoint-credentials",
        ),
        pytest.param(
            ((("inference", "local", "endpoint"), "ftp://127.0.0.1/v1"),),
            "project.inference.local.endpoint must be an absolute http(s) URL",
            id="inference-endpoint-scheme",
        ),
        pytest.param(
            ((("inference", "local", "model_id"), 7),),
            "project.inference.local.model_id must be a string",
            id="inference-model-id",
        ),
        pytest.param(
            ((("secrets", "references"), "local"),),
            "project.secrets.references must be a list",
            id="secrets-list",
        ),
        pytest.param(
            ((("secrets", "references"), [7]),),
            "project.secrets.references[0] must be a string",
            id="secrets-entry",
        ),
        pytest.param(
            ((("backup", "sessions"), "yes"),),
            "project.backup.sessions must be a boolean",
            id="backup-sessions",
        ),
        pytest.param(
            ((("backup", "databases"), "analytics"),),
            "project.backup.databases must be a list",
            id="backup-databases-list",
        ),
        pytest.param(
            ((("backup", "databases"), [1]),),
            "project.backup.databases[0] must be a string",
            id="backup-databases-entry",
        ),
    ],
)
def test_project_manifest_rejections_preserve_legacy_messages(
    repo_root: Path,
    tmp_path: Path,
    operations: tuple[tuple[tuple[str, ...], object], ...],
    message: str,
) -> None:
    project_dir = _project_root(tmp_path)
    _mutate_manifest(project_dir, *operations)
    with pytest.raises(ConfigError) as excinfo:
        repository(repo_root).project(None, project_root=project_dir)
    assert str(excinfo.value) == message


def test_project_manifest_optional_defaults_host_mount_and_placeholders(
    repo_root: Path, tmp_path: Path
) -> None:
    minimal = _manifest()
    del minimal["secrets"]
    del minimal["backup"]
    minimal["network"] = {"profiles": [], "allow": [], "deny": []}
    minimal["workspace"] = {"mount": "host", "git": {"mode": "existing"}}
    minimal["inference"] = {
        "mode": "local-only",
        "local": {"endpoint": "${OLLAMA_ENDPOINT}"},
    }
    project_dir = _project_root(tmp_path, minimal)

    loaded = repository(repo_root).project(None, project_root=project_dir)
    assert loaded.workspace.mount == "host"
    assert loaded.workspace.directory == str(project_dir.resolve())
    assert loaded.workspace.git.mode == "existing"
    assert loaded.inference.local is not None
    assert loaded.inference.local.endpoint == "${OLLAMA_ENDPOINT}"
    assert loaded.inference.local.model_id is None
    assert loaded.secrets.references == ()
    assert loaded.backup.sessions is True
    assert loaded.backup.databases == ()
    assert loaded.network.profiles == ()

    with pytest.raises(ConfigError) as excinfo:
        repository(repo_root).project("other", project_root=project_dir)
    assert str(excinfo.value) == (
        "project.name 'spec-project' does not match requested project 'other'"
    )
    with pytest.raises(ConfigError) as excinfo:
        repository(repo_root).project(None)
    assert str(excinfo.value) == "project name is required"


def _temp_legacy_repo(repo_root: Path, tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    shutil.copytree(repo_root / "config", root / "config")
    shutil.copytree(repo_root / "projects", root / "projects")
    return root


def test_legacy_manifest_rejections_match_project_owned_messages(
    repo_root: Path, tmp_path: Path
) -> None:
    root = _temp_legacy_repo(repo_root, tmp_path)
    path = root / "projects/demo-api.yaml"
    original = yaml.safe_load(path.read_text(encoding="utf-8"))

    def reject(mutate, name: str, message: str) -> None:
        data = yaml.safe_load(yaml.safe_dump(original))
        mutate(data)
        _write_yaml(path, data)
        with pytest.raises(ConfigError) as excinfo:
            repository(root).project(name)
        assert str(excinfo.value) == message

    reject(
        lambda data: data.update({"extra": "x"}),
        "demo-api",
        "unsupported keys in project demo-api: extra",
    )
    reject(
        lambda data: data["opencode"].update({"files": ["opencode/base.json"]}),
        "demo-api",
        "opencode files must live under config/opencode/",
    )
    reject(
        lambda data: data["environment"].update({"files": ["../outside.sbxenv.yaml"]}),
        "demo-api",
        "configuration path may not contain '..': ../outside.sbxenv.yaml",
    )
    reject(
        lambda data: data.update({"workspace": {"mount": "host"}}),
        "demo-api",
        "project.workspace.mount: host requires project-owned .sandbox configuration",
    )
    reject(
        lambda data: data.update({"security": {"mode": "strict"}}),
        "demo-api",
        "project.security.mode must be one of: enforced, warn",
    )
    reject(
        lambda data: data.update({"name": "other"}),
        "demo-api",
        "project.name must match the project file name",
    )
    reject(
        lambda data: data["inference"].update({"mode": "hosted"}),
        "demo-api",
        "hosted inference requires allow_hosted_data_transfer: true",
    )


def _plan_runner() -> FakeRunner:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout="ENVIRONMENT\n  Name: demo-api\n")
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": []}))
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        return result(argv)

    return FakeRunner(handler)


def test_typed_project_context_plan_hash_and_receipt_parity(
    repo_root: Path, tmp_path: Path
) -> None:
    state = StateStore(tmp_path / "state")
    context = load_project_context(
        "demo-api",
        root=repo_root,
        state=state,
        runner=_plan_runner(),
    )
    loaded = repository(repo_root).project("demo-api")
    assert context.project == loaded
    assert context.project.security.mode == "enforced"

    plan = provision_plan(context)
    assert len(plan.digest) == 64
    assert "Project: demo-api" in plan.body
    assert "Workspace mount: mountless (/home/agent/workspace/demo-api)" in plan.body
    assert "  mode: local-only" in plan.body
    assert "  allow_hosted_data_transfer: false" in plan.body
    assert provision_plan(context).digest == plan.digest

    hashes = project_config_hashes(context)
    assert hashes["project"] == config_files.file_sha256(repo_root / "projects/demo-api.yaml")
    assert hashes["opencode"] == config_files.file_sha256_str(opencode_json(context))
    assert len(hashes["network"]) == 64
    assert len(hashes["template"]) == 64

    write_receipt(
        context,
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=None,
        status="commissioned",
    )
    receipt = state.read_receipt("demo-api")
    assert receipt is not None
    assert receipt["inference"] == loaded.inference.to_dict()
    assert receipt["workspace"] == {
        "mount": "none",
        "directory": "/home/agent/workspace/demo-api",
    }
    assert receipt["connection"] == {"strategy": "desktop-ssh", "host_port": 49375}
    assert receipt["opencode"] == {
        "files": ["config/opencode/base.json", "config/opencode/local.json"],
        "connection": "desktop-ssh",
    }
    context.receipt = receipt
    assert recreation_reasons(context) == []


@pytest.mark.parametrize(
    ("endpoint", "destination"),
    [
        ("http://127.0.0.1:11434/v1", "127.0.0.1:11434"),
        ("http://127.0.0.1:080/v1", "127.0.0.1:80"),
        (" http://127.0.0.1/v1", "127.0.0.1:80"),
        ("http://127.0.0.1:\t80/v1", "127.0.0.1:80"),
    ],
)
def test_manifest_endpoint_roundtrips_through_load_context(
    repo_root: Path,
    tmp_path: Path,
    endpoint: str,
    destination: str,
) -> None:
    manifest = _manifest()
    manifest["opencode"]["files"].append("catalog:opencode/local.json")
    manifest["inference"]["local"]["endpoint"] = endpoint
    project_dir = _project_root(tmp_path, manifest)
    loaded = repository(repo_root).project(None, project_root=project_dir)
    assert loaded.inference.local is not None
    assert loaded.inference.local.endpoint == endpoint
    assert replace(loaded.inference.local, endpoint=endpoint).endpoint == endpoint
    context = load_project_context(
        None,
        root=repo_root,
        state=StateStore(tmp_path / "state"),
        runner=_plan_runner(),
        project_root=project_dir,
    )
    assert context.project.inference.local is not None
    assert context.project.inference.local.endpoint == endpoint
    assert context.local_endpoint == endpoint
    assert context.variables["SANDBOXSPEC_LOCAL_DESTINATION"] == destination


def _scan_source_loader_usage(
    root: Path,
) -> tuple[list[tuple[str, int, str]], list[tuple[str, str]], list[tuple[str, str]]]:
    direct_calls: list[tuple[str, int, str]] = []
    imported_loaders: list[tuple[str, str]] = []
    indexing: list[tuple[str, str]] = []
    for path in sorted(root.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        relative = str(path.relative_to(root))
        direct_calls.extend(
            (relative, node.lineno, node.attr)
            for node in ast.walk(tree)
            if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "config"
            and node.attr.startswith("load_")
            and node.attr != "load_settings"
        )
        imported_loaders.extend(
            (relative, alias.name)
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module == "sandboxspec.config"
            for alias in node.names
            if alias.name.startswith("load_") and alias.name != "load_settings"
        )
        indexing.extend(
            (relative, marker)
            for marker in ("context.project[", 'project["', "project['")
            if marker in source
        )
    return direct_calls, imported_loaders, indexing


def test_config_module_only_keeps_settings_clock_and_compatibility_wrappers() -> None:
    config_path = _DOMAIN_ROOT / "config.py"
    tree = ast.parse(config_path.read_text(encoding="utf-8"))
    functions = {
        node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert functions == {
        "utc_clock",
        "_require_aware_utc",
        "format_utc_timestamp",
        "format_backup_timestamp",
        "active_settings",
        "use_settings",
        "load_settings",
        "settings_scope",
        "current_settings",
        "catalog_root",
        "user_config_root",
        "platform_config_path",
    }
    classes = {node.name for node in tree.body if isinstance(node, ast.ClassDef)}
    assert classes == {"AppSettings"}
    assignments = {
        target.id
        for node in tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    } | {
        node.target.id
        for node in tree.body
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
    }
    assert assignments == {"_DEFAULT_CATALOG_ROOT", "Clock", "_ACTIVE_SETTINGS", "file_sha256"}

    config_imports = _module_imports(config_path)
    assert "sandboxspec.adapters.catalog_repository" in config_imports
    assert not {
        module
        for module in config_imports
        if module.split(".", 1)[0] in {"yaml", "json", "subprocess"}
    }
    for removed in (
        "load_yaml",
        "load_json",
        "load_project",
        "load_platform",
        "load_profile",
        "load_template",
        "load_secrets_catalog",
        "list_named_configs",
    ):
        assert not hasattr(config, removed), removed


def test_sources_have_no_direct_config_loaders_or_typed_project_indexing() -> None:
    direct_calls, imported_loaders, indexing = _scan_source_loader_usage(_DOMAIN_ROOT)
    assert direct_calls == []
    assert imported_loaders == []
    assert indexing == []


def test_domain_project_is_pure_and_catalog_adapter_has_no_config_import() -> None:
    domain_imports = _module_imports(_DOMAIN_ROOT / "domain/project.py")
    assert domain_imports
    sandbox_imports = {module for module in domain_imports if module.startswith("sandboxspec.")}
    assert all(module.startswith("sandboxspec.domain") for module in sandbox_imports)
    external_imports = domain_imports - sandbox_imports
    assert all(module.split(".", 1)[0] in sys.stdlib_module_names for module in external_imports)
    forbidden_roots = {
        "os",
        "urllib",
        "yaml",
        "subprocess",
        "shutil",
        "tempfile",
        "tarfile",
        "fcntl",
        "socket",
        "http",
    }
    forbidden_external = {
        module for module in external_imports if module.split(".", 1)[0] in forbidden_roots
    }
    assert forbidden_external == set()
    assert "sandboxspec.domain.urls" in domain_imports
    assert not any(module.startswith("urllib") for module in domain_imports)

    adapter_imports = _module_imports(_DOMAIN_ROOT / "adapters/catalog_repository.py")
    assert "sandboxspec.adapters.config_files" in adapter_imports
    assert "sandboxspec.config" not in adapter_imports
    assert not any(module.startswith("sandboxspec.config.") for module in adapter_imports)
