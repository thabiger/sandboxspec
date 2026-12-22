"""Tests for project context, plans, provision and reconcile use cases."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import variables
from sandboxspec.domain.errors import ConfigError, ConflictError, RuntimeFailure
from sandboxspec.domain.scaffold import (
    DEFAULT_LLM_ENDPOINT_TEMPLATE,
    DEFAULT_LOCAL_ENDPOINT,
)
from sandboxspec.services.project_context import project_path, project_source
from tests.fake_runner import (
    FakeRunner,
    inspect_payload,
    native_rule,
    result,
    sandbox_list,
    settings_payload,
)
from tests.support import (
    load_project_context,
    provision_plan,
    provision_project,
    reconcile_project,
    scaffold_project,
    write_receipt,
)

_GIB = 1024**3
_PROBE_OUTPUT = "\n".join(
    [
        "USER=agent",
        "UID=1000",
        "HOME=/home/agent",
        "PWD=/home/agent/workspace",
        "ARCH=aarch64",
        "OS_ID=debian",
        "OS_VERSION=13",
        "OS_PRETTY=Debian GNU/Linux 13 (trixie)",
        "PYTHON=/usr/bin/python3",
        "GO=",
        "DOCKER=/usr/bin/docker",
        "VIM=/usr/bin/vim",
        "GIT=/usr/bin/git",
    ]
)


@pytest.fixture(autouse=True)
def _plenty_of_disk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _path: SimpleNamespace(total=100 * _GIB, used=50 * _GIB, free=50 * _GIB),
    )


def _split_target(value: str) -> tuple[str, str | None]:
    normalized = value.strip().lower().rstrip(".")
    if ":" in normalized:
        host, port = normalized.rsplit(":", 1)
        return host, port
    return normalized, None


def _resource_covers(resource: str, target: str) -> bool:
    resource_host, resource_port = _split_target(resource)
    target_host, target_port = _split_target(target)
    if resource_port is not None and target_port is not None and resource_port != target_port:
        return False
    if resource_host in {"**", "*"} or resource_host == target_host:
        return True
    if resource_host.startswith("*."):
        suffix = resource_host[1:]
        return target_host.endswith(suffix) and target_host != suffix[1:]
    return resource_host.startswith("**.") and target_host.endswith(resource_host[2:])


class _LifecycleNative:
    """Stateful in-memory fake native toolchain for provision/reconcile flows."""

    def __init__(self, name: str = "demo-api", *, sandbox_exists: bool = False) -> None:
        self.name = name
        self.sandbox_exists = sandbox_exists
        self.rules: list[dict[str, Any]] = []
        self.guest_files: dict[str, str] = {}
        self.settings = settings_payload()
        self.env_create_code = 0
        self.fail_create: str | None = None
        self.force_check_allowed: bool | None = None
        self._added = 0
        self.runner = FakeRunner(self.handle)

    @staticmethod
    def _option(argv: list[str], option: str) -> str | None:
        if option not in argv:
            return None
        index = argv.index(option)
        return argv[index + 1] if index + 1 < len(argv) else None

    def add_rule(
        self, decision: str, destination: str, sandbox: str, protocols: list[str] | None = None
    ) -> None:
        self._added += 1
        record = native_rule(
            f"added-{self._added}",
            decision,
            destination,
            scope=f"sandbox:{sandbox}",
            applies_to=f"sandbox:{sandbox}",
            sandbox_id=sandbox,
        )
        record["protocols"] = protocols or ["tcp"]
        self.rules.append(record)

    def _policy_allowed(self, target: str, sandbox: str) -> bool:
        if self.force_check_allowed is not None:
            return self.force_check_allowed
        effective = [
            rule
            for rule in self.rules
            if rule["applies_to"] in {"all", "global"}
            or rule["scope"] == "global"
            or rule["sandbox_id"] == sandbox
            or rule["applies_to"] == f"sandbox:{sandbox}"
        ]
        for rule in effective:
            if rule["decision"] == "deny" and any(
                _resource_covers(str(resource), target) for resource in rule["resources"]
            ):
                return False
        return any(
            rule["decision"] == "allow"
            and any(_resource_covers(str(resource), target) for resource in rule["resources"])
            for rule in effective
        )

    def handle(  # noqa: C901, PLR0911, PLR0912, PLR0915  fake sbx dispatcher
        self, argv: list[str], _kwargs: dict[str, Any]
    ):
        if argv == ["sbx", "settings", "ls", "--format", "json"]:
            visible = [item for item in self.settings if item["key"] != "feature.ssh"]
            return result(argv, stdout=json.dumps(visible))
        if argv[:3] == ["sbx", "settings", "get"]:
            record = next((item for item in self.settings if item["key"] == argv[3]), None)
            if record is None:
                return result(argv, code=1, stderr=f"unknown setting: {argv[3]}")
            return result(argv, stdout=json.dumps(record))
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": self.rules}))
        if argv[:4] in (
            ["sbx", "policy", "allow", "network"],
            ["sbx", "policy", "deny", "network"],
        ):
            sandbox = self._option(argv, "--sandbox") or self.name
            protocols = (
                [self._option(argv, "--protocol") or "tcp"] if "--protocol" in argv else ["tcp"]
            )
            self.add_rule(argv[2], argv[-1], sandbox, protocols)
            return result(argv)
        if argv[:4] == ["sbx", "policy", "rm", "network"]:
            rule_id = self._option(argv, "--id")
            self.rules = [rule for rule in self.rules if rule["id"] != rule_id]
            return result(argv)
        if argv[:4] == ["sbx", "policy", "check", "network"]:
            sandbox = self._option(argv, "--sandbox") or self.name
            target = argv[-1]
            allowed = self._policy_allowed(target, sandbox)
            payload = {
                "allowed": allowed,
                "target": target,
                "context": f"sandbox:{sandbox}",
                "rule": "test-rule",
                "reason": "" if allowed else "Denied by test rule",
            }
            return result(argv, code=0 if allowed else 1, stdout=json.dumps(payload))
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout=f"ENVIRONMENT\n  Name: {self.name}\n")
        if argv[:3] == ["sbx", "env", "create"]:
            if self.fail_create is not None:
                raise RuntimeFailure(self.fail_create)
            if self.env_create_code:
                return result(argv, code=self.env_create_code, stderr="native create failed")
            self.sandbox_exists = True
            return result(argv)
        if argv[:2] == ["sbx", "ls"]:
            records = sandbox_list(self.name) if self.sandbox_exists else []
            return result(argv, stdout=json.dumps(records))
        if argv[:2] == ["sbx", "inspect"]:
            if not self.sandbox_exists:
                return result(argv, code=1, stderr=f"sandbox not found: {self.name}")
            return result(argv, stdout=json.dumps(inspect_payload(self.name)))
        if argv[:2] == ["sbx", "cp"]:
            source, destination = argv[2], argv[3]
            if ":" in destination and ":" not in source:
                guest_path = destination.split(":", 1)[1]
                if guest_path.endswith("/opencode/opencode.json"):
                    self.guest_files[guest_path] = Path(source).read_text(encoding="utf-8")
            return result(argv)
        if argv[:2] == ["sbx", "exec"]:
            command = argv[argv.index("--") + 1 :] if "--" in argv else []
            if command[:1] == ["cat"]:
                path = command[1] if len(command) > 1 else ""
                if path in self.guest_files:
                    return result(argv, stdout=self.guest_files[path])
                return result(argv, code=1, stderr=f"cat: {path}: No such file or directory")
            if len(command) >= 3 and command[:2] == ["/bin/sh", "-c"] and "id -un" in command[2]:
                return result(argv, stdout=_PROBE_OUTPUT + "\n")
            if command[:3] == ["opencode", "session", "list"]:
                return result(argv, stdout="[]")
            return result(argv)
        return result(argv)


def _journal_events(state: StateStore) -> list[dict[str, Any]]:
    path = state.path("journal", "operations.jsonl")
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_load_context_resolves_project_variables_and_inputs(
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = (tmp_path / "variable-project").resolve()
    project_dir.mkdir()
    (project_dir / "pyproject.toml").write_text(
        "[project]\nname = 'variable-project'\n", encoding="utf-8"
    )
    scaffold_project(project_dir, catalog_root=repo_root, local_endpoint="${LLM_ENDPOINT}")
    env_path = project_dir / ".sandbox/variable-project.sbxenv.yaml"
    data = yaml.safe_load(env_path.read_text(encoding="utf-8"))
    data["env"] = {"LLM_ENDPOINT": "http://127.0.0.1:11435/v1"}
    env_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

    state = StateStore(tmp_path / "state")
    native = _LifecycleNative("variable-project")
    context = load_project_context(
        None, root=repo_root, state=state, runner=native.runner, project_root=project_dir
    )

    assert context.project.name == "variable-project"
    assert context.project_root == project_dir
    assert context.mode == "enforced"
    assert context.receipt is None
    assert context.local_endpoint == "http://127.0.0.1:11435/v1"
    assert context.project.inference.local is not None
    assert context.project.inference.local.endpoint == context.local_endpoint
    assert context.variables[variables.LOCAL_ENDPOINT_VAR] == context.local_endpoint
    resolution = context.variable_resolutions["project.inference.local.endpoint"]
    assert resolution.template == "${LLM_ENDPOINT}"
    assert any(rule.destination == "127.0.0.1:11435" for rule in context.composed.allows)
    assert (
        context.opencode_config["providers"]["local"]["settings"]["baseURL"]
        == context.local_endpoint
    )
    assert context.security_issues == []
    assert [env.reference for env in context.files] == [
        "catalog:environments/base.sbxenv.yaml",
        "catalog:environments/python.sbxenv.yaml",
        "variable-project.sbxenv.yaml",
    ]
    assert context.template.order == ["base", "python"]
    assert project_path(context) == project_dir / ".sandbox/sandbox.yaml"
    assert project_source(context) == {
        "layout": "workspace",
        "project_root": str(project_dir),
    }


def test_provision_plan_is_deterministic_and_reflects_sandbox_and_receipt(
    repo_root: Path, tmp_path: Path
) -> None:
    state = StateStore(tmp_path / "state")
    native = _LifecycleNative()
    context = load_project_context("demo-api", root=repo_root, state=state, runner=native.runner)

    plan = provision_plan(context)
    assert plan == provision_plan(context)
    assert plan.title == "Project provisioning plan"
    assert len(plan.digest) == 64
    expected_lines = [
        "Project: demo-api",
        "Guardrail mode: enforced",
        "Workspace mount: mountless (/home/agent/workspace/demo-api)",
        "Risk warnings: (none)",
        "Declared kits: (none)",
        "Template: python (chain: base -> python)",
        "  - config/environments/base.sbxenv.yaml sha256=",
        "Native `sbx env plan` output:",
        "ENVIRONMENT\n  Name: demo-api",
        "Network policy plan for sandbox demo-api:",
        "OpenCode files: config/opencode/base.json, config/opencode/local.json",
        "  local provider baseURL: http://127.0.0.1:11434/v1",
        "  mode: local-only",
        "  = composition assertions passed",
        "Existing sandbox: no",
        "Receipt: absent",
    ]
    for line in expected_lines:
        assert line in plan.body

    existing_native = _LifecycleNative(sandbox_exists=True)
    existing_context = load_project_context(
        "demo-api", root=repo_root, state=state, runner=existing_native.runner
    )
    existing_plan = provision_plan(existing_context)
    assert "Existing sandbox: yes" in existing_plan.body
    assert existing_plan.digest != plan.digest

    write_receipt(
        context,
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=None,
        status="commissioned",
    )
    reloaded = load_project_context("demo-api", root=repo_root, state=state, runner=native.runner)
    receipt_plan = provision_plan(reloaded)
    assert "Receipt: present" in receipt_plan.body
    assert receipt_plan.digest != plan.digest


def test_provision_success_commissions_project_and_journals(  # noqa: PLR0915  contract test
    repo_root: Path, tmp_path: Path
) -> None:
    state = StateStore(tmp_path / "state")
    native = _LifecycleNative()
    context = load_project_context("demo-api", root=repo_root, state=state, runner=native.runner)

    result_obj = provision_project(context)

    assert result_obj.sandbox_id == "sandbox-id-123"
    assert result_obj.status == "commissioned"
    assert result_obj.policy_result is not None
    assert result_obj.policy_result.added_rule_ids
    assert result_obj.policy_result.revoked_rule_ids == []
    assert result_obj.adopted_rule_ids == sorted(result_obj.policy_result.added_rule_ids)
    assert result_obj.inherited_rule_ids == []
    assert result_obj.bootstrap.checks
    create_calls = [call for call in native.runner.calls if call[:3] == ["sbx", "env", "create"]]
    assert len(create_calls) == 1
    assert create_calls[0][:5] == ["sbx", "env", "create", "--name", "demo-api"]
    assert "--force" not in create_calls[0]
    assert any(call[:4] == ["sbx", "policy", "allow", "network"] for call in native.runner.calls)
    assert any(call[:4] == ["sbx", "policy", "deny", "network"] for call in native.runner.calls)
    guest_commands = [call for call in native.runner.calls if call[:2] == ["sbx", "exec"]]
    assert any("apt-get" in call for call in guest_commands)
    assert any("git" in call and "init" in call for call in guest_commands)
    deployed = json.loads(native.guest_files["/home/agent/.config/opencode/opencode.json"])
    assert deployed["model"] == "local/llama"
    assert state.path("evidence", "opencode-demo-api.json").is_file()

    receipt = state.read_receipt("demo-api")
    assert receipt is not None
    assert receipt["status"] == "commissioned"
    assert receipt["sandbox"] == {"name": "demo-api", "id": "sandbox-id-123"}
    assert receipt["policy"]["owned_rule_ids"] == sorted(result_obj.policy_result.added_rule_ids)
    assert receipt["policy"]["revoked_rule_ids"] == []
    assert receipt["workspace"] == {"mount": "none", "directory": "/home/agent/workspace/demo-api"}
    assert receipt["connection"] == {"strategy": "desktop-ssh", "host_port": 49375}
    assert receipt["inference"]["local"]["endpoint"] == "http://127.0.0.1:11434/v1"
    assert receipt["template"]["name"] == "python"
    assert receipt["template"]["checks"]
    assert set(receipt["config_hashes"]) == {
        "project",
        "environment",
        "opencode",
        "template",
        "network",
    }
    assert receipt["accepted_warnings"] == []
    assert receipt["kits"] == []
    events = _journal_events(state)
    assert [entry["event"] for entry in events] == ["provision.start", "provision.complete"]
    assert events[0]["details"] == {"project": "demo-api", "resume": False}
    assert events[1]["details"] == {"project": "demo-api", "sandbox_id": "sandbox-id-123"}


def test_provision_failure_journals_redacted_error_and_leaves_no_receipt(
    repo_root: Path, tmp_path: Path
) -> None:
    state = StateStore(tmp_path / "state")
    native = _LifecycleNative()
    secret = "sk-1234567890abcdefghij"  # noqa: S105  synthetic redaction fixture
    native.fail_create = f"native create failed with token {secret}"
    context = load_project_context("demo-api", root=repo_root, state=state, runner=native.runner)

    with pytest.raises(RuntimeFailure, match="native create failed"):
        provision_project(context)

    events = _journal_events(state)
    assert [entry["event"] for entry in events] == ["provision.start", "provision.failed"]
    assert events[1]["details"]["project"] == "demo-api"
    error = events[1]["details"]["error"]
    assert secret not in error
    assert "<redacted>" in error
    assert secret not in state.path("journal", "operations.jsonl").read_text(encoding="utf-8")
    assert state.read_receipt("demo-api") is None


def test_provision_native_create_failure_is_journaled(repo_root: Path, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "state")
    native = _LifecycleNative()
    native.env_create_code = 3
    context = load_project_context("demo-api", root=repo_root, state=state, runner=native.runner)

    with pytest.raises(
        ConflictError, match="native environment creation failed with exit status 3"
    ):
        provision_project(context)

    events = _journal_events(state)
    assert [entry["event"] for entry in events] == ["provision.start", "provision.failed"]
    assert events[1]["details"] == {
        "project": "demo-api",
        "error": "native environment creation failed with exit status 3",
    }
    assert state.read_receipt("demo-api") is None
    assert any(call[:3] == ["sbx", "env", "create"] for call in native.runner.calls)


def test_provision_refuses_existing_sandbox_and_missing_resume_without_journal(
    repo_root: Path, tmp_path: Path
) -> None:
    state = StateStore(tmp_path / "state")
    existing_native = _LifecycleNative(sandbox_exists=True)
    existing_context = load_project_context(
        "demo-api", root=repo_root, state=state, runner=existing_native.runner
    )
    with pytest.raises(ConflictError, match="already exists"):
        provision_project(existing_context)
    assert _journal_events(state) == []

    missing_native = _LifecycleNative()
    missing_context = load_project_context(
        "demo-api", root=repo_root, state=state, runner=missing_native.runner
    )
    with pytest.raises(ConflictError, match="cannot resume"):
        provision_project(missing_context, resume=True)
    assert _journal_events(state) == []
    all_calls = existing_native.runner.calls + missing_native.runner.calls
    assert not any(call[:3] == ["sbx", "env", "create"] for call in all_calls)


def test_provision_resume_commissions_existing_sandbox_without_create(
    repo_root: Path, tmp_path: Path
) -> None:
    state = StateStore(tmp_path / "state")
    native = _LifecycleNative(sandbox_exists=True)
    context = load_project_context("demo-api", root=repo_root, state=state, runner=native.runner)

    result_obj = provision_project(context, resume=True)

    assert result_obj.status == "commissioned"
    assert not any(call[:3] == ["sbx", "env", "create"] for call in native.runner.calls)
    events = _journal_events(state)
    assert [entry["event"] for entry in events] == ["provision.start", "provision.complete"]
    assert events[0]["details"] == {"project": "demo-api", "resume": True}
    assert state.read_receipt("demo-api")["status"] == "commissioned"


def _provisioned_context(repo_root: Path, tmp_path: Path):
    state = StateStore(tmp_path / "state")
    native = _LifecycleNative()
    context = load_project_context("demo-api", root=repo_root, state=state, runner=native.runner)
    provision_project(context)
    reloaded = load_project_context("demo-api", root=repo_root, state=state, runner=native.runner)
    return state, native, reloaded


def test_reconcile_refuses_missing_sandbox_and_recreation_required(
    repo_root: Path, tmp_path: Path
) -> None:
    state = StateStore(tmp_path / "state")
    missing_native = _LifecycleNative()
    missing_context = load_project_context(
        "demo-api", root=repo_root, state=state, runner=missing_native.runner
    )
    with pytest.raises(ConflictError, match="does not exist"):
        reconcile_project(missing_context)

    existing_native = _LifecycleNative(sandbox_exists=True)
    existing_context = load_project_context(
        "demo-api", root=repo_root, state=state, runner=existing_native.runner
    )
    with pytest.raises(ConflictError, match="recreation/migration is required"):
        reconcile_project(existing_context)

    assert _journal_events(state) == []
    all_calls = missing_native.runner.calls + existing_native.runner.calls
    assert not any(
        call[:3] in (["sbx", "env", "create"], ["sbx", "env", "rm"]) for call in all_calls
    )


def test_reconcile_success_after_provision_updates_receipt_and_journal(
    repo_root: Path, tmp_path: Path
) -> None:
    state, native, context = _provisioned_context(repo_root, tmp_path)
    calls_before = len(native.runner.calls)

    result_obj = reconcile_project(context)

    assert result_obj.status == "reconciled"
    assert result_obj.sandbox_id == "sandbox-id-123"
    assert result_obj.policy_result is None
    assert result_obj.adopted_rule_ids
    new_calls = native.runner.calls[calls_before:]
    assert not any(
        call[:3] in (["sbx", "env", "create"], ["sbx", "env", "rm"]) for call in new_calls
    )
    assert not any(call[:2] == ["sbx", "stop"] for call in new_calls)
    receipt = state.read_receipt("demo-api")
    assert receipt is not None
    assert receipt["status"] == "reconciled"
    assert receipt["policy"]["owned_rule_ids"] == sorted(result_obj.adopted_rule_ids)
    assert receipt["connection"] == {"strategy": "desktop-ssh", "host_port": 49375}
    assert receipt["source"]["layout"] == "legacy"
    events = _journal_events(state)
    assert events[-1]["event"] == "reconcile.complete"
    assert events[-1]["details"] == {"project": "demo-api"}


def test_reconcile_refuses_policy_conflicts(repo_root: Path, tmp_path: Path) -> None:
    state, native, context = _provisioned_context(repo_root, tmp_path)
    native.rules = [
        rule
        for rule in native.rules
        if not (rule["decision"] == "allow" and "pypi.org:443" in rule["resources"])
    ]
    native.rules.append(
        native_rule(
            "manual-deny",
            "deny",
            "pypi.org:443",
            scope="sandbox:demo-api",
            applies_to="sandbox:demo-api",
            origin="local",
            editable=True,
            sandbox_id="demo-api",
        )
    )

    with pytest.raises(ConflictError, match="conflicts with editable local rule"):
        reconcile_project(context)

    assert state.read_receipt("demo-api")["status"] == "commissioned"
    assert all(entry["event"] != "reconcile.complete" for entry in _journal_events(state))


def test_reconcile_refuses_effective_policy_verification_failure(
    repo_root: Path, tmp_path: Path
) -> None:
    state, native, context = _provisioned_context(repo_root, tmp_path)
    native.force_check_allowed = False

    with pytest.raises(ConflictError, match="effective policy verification failed"):
        reconcile_project(context)

    assert state.read_receipt("demo-api")["status"] == "commissioned"
    assert all(entry["event"] != "reconcile.complete" for entry in _journal_events(state))


def test_scaffold_project_writes_manifest_and_environment_then_refuses_overwrite(
    repo_root: Path, tmp_path: Path
) -> None:
    project_dir = (tmp_path / "scaffold-demo").resolve()
    project_dir.mkdir()
    (project_dir / "pyproject.toml").write_text(
        "[project]\nname = 'scaffold-demo'\n", encoding="utf-8"
    )

    created = scaffold_project(project_dir, catalog_root=repo_root)

    assert created.project_root == project_dir
    assert created.project_name == "scaffold-demo"
    assert created.template == "python"
    assert created.profiles == (
        "base",
        "os-packages",
        "opencode",
        "vscode",
        "python",
        "local-llm",
        "local-only",
    )
    assert created.workspace_mount == "none"
    assert created.inference_mode == "local-only"
    assert created.local_endpoint == DEFAULT_LLM_ENDPOINT_TEMPLATE
    assert created.unseeded_variables == ()
    assert created.manifest == project_dir / ".sandbox/sandbox.yaml"
    assert created.environment_file == project_dir / ".sandbox/scaffold-demo.sbxenv.yaml"
    manifest = yaml.safe_load(created.manifest.read_text(encoding="utf-8"))
    assert manifest["environment"]["files"] == [
        "catalog:environments/base.sbxenv.yaml",
        "catalog:environments/python.sbxenv.yaml",
        "scaffold-demo.sbxenv.yaml",
    ]
    assert manifest["workspace"] == {
        "directory": "/home/agent/workspace/scaffold-demo",
        "git": {"mode": "init", "branch": "main"},
    }
    assert manifest["inference"]["local"]["endpoint"] == DEFAULT_LLM_ENDPOINT_TEMPLATE
    env_layer = yaml.safe_load(created.environment_file.read_text(encoding="utf-8"))
    assert env_layer == {
        "schemaVersion": "1",
        "name": "scaffold-demo",
        "agent": "opencode",
        "env": {"LLM_ENDPOINT": DEFAULT_LOCAL_ENDPOINT},
    }

    with pytest.raises(ConflictError, match="workspace is already initialized"):
        scaffold_project(project_dir, catalog_root=repo_root)


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (
            {"profiles": ["base", "local-only"], "extra_profiles": ["git"]},
            "profiles may not be combined",
        ),
        ({"profiles": ["base"]}, "requires the 'local-only' profile"),
        (
            {"profiles": ["base", "local-only", "local-llm"], "inference_mode": "hosted"},
            "requires --llm-endpoint",
        ),
    ],
)
def test_scaffold_project_rejects_invalid_options_without_writing(
    repo_root: Path,
    tmp_path: Path,
    options: dict[str, Any],
    message: str,
) -> None:
    project_dir = (tmp_path / "invalid-scaffold").resolve()
    project_dir.mkdir()

    with pytest.raises(ConfigError, match=message):
        scaffold_project(project_dir, catalog_root=repo_root, **options)

    assert not (project_dir / ".sandbox").exists()


def test_scaffold_project_requires_directory_and_refuses_existing_env_layer(
    repo_root: Path, tmp_path: Path
) -> None:
    missing = tmp_path / "missing"
    with pytest.raises(ConfigError, match="project directory does not exist"):
        scaffold_project(missing, catalog_root=repo_root)

    project_dir = (tmp_path / "partial-layer").resolve()
    project_dir.mkdir()
    layer = project_dir / ".sandbox/partial-layer.sbxenv.yaml"
    layer.parent.mkdir(parents=True)
    layer.write_text('schemaVersion: "1"\nname: partial-layer\nagent: opencode\n', encoding="utf-8")
    with pytest.raises(ConflictError, match="project environment layer already exists"):
        scaffold_project(project_dir, catalog_root=repo_root, name="partial-layer", template="base")
    assert not (project_dir / ".sandbox/sandbox.yaml").exists()
