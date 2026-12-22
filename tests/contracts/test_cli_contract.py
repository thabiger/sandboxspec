"""CLI contract tests with deterministic fake native tools."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import re
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from sandboxspec import app, cli, config, scaffold
from sandboxspec.commands import apply as apply_command
from sandboxspec.commands import backup as backup_command
from sandboxspec.commands import config as config_command
from sandboxspec.commands import connect as connect_command
from sandboxspec.commands import discover as discover_command
from sandboxspec.commands import init as init_command
from sandboxspec.commands import plan as plan_command
from sandboxspec.commands import platform as platform_command
from sandboxspec.commands import provision as provision_command
from sandboxspec.commands import reconcile as reconcile_command
from sandboxspec.commands import remove as remove_command
from sandboxspec.commands import restore as restore_command
from sandboxspec.commands import verify as verify_command
from sandboxspec.errors import (
    AppError,
    BackupError,
    Cancelled,
    CapabilityError,
    ConfigError,
    ConflictError,
    ExitCode,
    RuntimeFailure,
    SecurityBlock,
)
from tests.contracts.cli_harness import FakeNative, evidence_path, plan_digest, printed_path
from tests.fake_runner import FakeRunner, result, settings_payload

_GIB = 1024**3


@pytest.fixture(autouse=True)
def _cli_contract_environment(isolated_state: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    for name in ("PROJECT", "BACKUP", "SANDBOXSPEC_CATALOG"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def install_native(monkeypatch: pytest.MonkeyPatch) -> Callable[..., FakeNative]:
    def _install(**kwargs: Any) -> FakeNative:
        native = FakeNative(**kwargs)
        native.install(monkeypatch)
        return native

    return _install


@pytest.fixture
def plenty_of_disk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _path: SimpleNamespace(total=100 * _GIB, used=50 * _GIB, free=50 * _GIB),
    )


def _state_root() -> Path:
    return Path(os.environ["SANDBOXSPEC_STATE"]).resolve()


def _provision_demo_api(capsys: pytest.CaptureFixture[str]) -> None:
    assert app.main(["provision", "--project", "demo-api"]) == 8
    digest = plan_digest(capsys.readouterr().out)
    assert app.main(["provision", "--project", "demo-api", "--confirm-hash", digest]) == 0
    capsys.readouterr()


def _create_mountless_backup(capsys: pytest.CaptureFixture[str], *, project: str = "demo-api") -> tuple[str, Path]:
    assert app.main(["backup", "--project", project]) == 8
    digest = plan_digest(capsys.readouterr().out)
    assert app.main(["backup", "--project", project, "--confirm-hash", digest]) == 0
    output = capsys.readouterr().out
    match = re.search(r"^Backup complete: (.+)$", output, re.MULTILINE)
    assert match is not None, output
    backup_id = match.group(1).strip()
    directory = printed_path(output, "Directory: ")
    return backup_id, directory


def test_exit_code_values_are_stable() -> None:
    assert int(ExitCode.SUCCESS) == 0
    assert int(ExitCode.INVALID_CONFIG) == 2
    assert int(ExitCode.MISSING_CAPABILITY) == 3
    assert int(ExitCode.SECURITY_BLOCK) == 4
    assert int(ExitCode.CONFLICT_OR_DRIFT) == 5
    assert int(ExitCode.RUNTIME_FAILURE) == 6
    assert int(ExitCode.BACKUP_FAILURE) == 7
    assert int(ExitCode.CANCELLED) == 8


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ConfigError("bad config"), 2),
        (CapabilityError("missing tool"), 3),
        (SecurityBlock("blocked"), 4),
        (ConflictError("conflict"), 5),
        (RuntimeFailure("runtime failure"), 6),
        (BackupError("backup failure"), 7),
        (Cancelled("cancelled"), 8),
        (AppError("generic error"), 6),
        (AppError("override error", exit_code=ExitCode.BACKUP_FAILURE), 7),
    ],
)
def test_run_cli_maps_each_app_error_to_stable_exit_code(
    error: AppError,
    expected: int,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fail(_argv: Any) -> int:
        raise error

    assert cli.run_cli(fail, []) == expected
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"error: {error}\n"


def test_run_cli_maps_keyboard_interrupt_to_cancelled(capsys: pytest.CaptureFixture[str]) -> None:
    def interrupt(_argv: Any) -> int:
        raise KeyboardInterrupt

    assert cli.run_cli(interrupt, []) == int(ExitCode.CANCELLED)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "cancelled\n"


def test_run_cli_returns_command_status_and_passes_argv() -> None:
    seen: list[str] = []

    def command(argv: Any) -> int:
        seen.extend(argv)
        return 7

    assert cli.run_cli(command, ["a", "b"]) == 7
    assert seen == ["a", "b"]


def test_run_cli_redacts_error_text(capsys: pytest.CaptureFixture[str]) -> None:
    secret = "sk-1234567890abcdefghij"

    def fail(_argv: Any) -> int:
        raise ConfigError(f"failed with {secret}")

    assert cli.run_cli(fail, []) == int(ExitCode.INVALID_CONFIG)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "<redacted>" in captured.err
    assert secret not in captured.err


def test_app_help_and_unknown_command_contract(capsys: pytest.CaptureFixture[str]) -> None:
    for argv in ([], ["-h"], ["--help"]):
        assert app.main(argv) == 0
        captured = capsys.readouterr()
        assert captured.err == ""
        assert captured.out.startswith("usage: sandboxspec <command> [options]\n")
        assert "  config init|path" in captured.out
        assert "  host plan|check|apply" in captured.out
        assert "  discover" in captured.out
        assert "Legacy catalog projects remain available with --project NAME." in captured.out

    assert app.main(["definitely-unknown"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("error: unknown command: definitely-unknown\n")
    assert "usage: sandboxspec <command> [options]" in captured.err


_COMMAND_MODULES = [
    ("config", config_command),
    ("init", init_command),
    ("plan", plan_command),
    ("apply", apply_command),
    ("provision", provision_command),
    ("reconcile", reconcile_command),
    ("verify", verify_command),
    ("connect", connect_command),
    ("backup", backup_command),
    ("restore", restore_command),
    ("remove", remove_command),
    ("discover", discover_command),
    ("host", platform_command),
]


@pytest.mark.parametrize(
    ("command", "module"),
    _COMMAND_MODULES,
    ids=[name for name, _module in _COMMAND_MODULES],
)
def test_command_help_exits_zero_for_app_and_direct_main(
    command: str,
    module: Any,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as from_app:
        app.main([command, "--help"])
    assert from_app.value.code == 0
    captured = capsys.readouterr()
    assert "usage:" in captured.out
    assert captured.err == ""

    with pytest.raises(SystemExit) as from_module:
        module.main(["--help"])
    assert from_module.value.code == 0
    captured = capsys.readouterr()
    assert "usage:" in captured.out
    assert captured.err == ""


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["plan", "--unknown-option"], "unrecognized arguments: --unknown-option"),
        (["host", "unknown"], "invalid choice: 'unknown'"),
        (["config"], "the following arguments are required: command"),
        (["config", "unknown"], "invalid choice: 'unknown'"),
        (["plan", "--project"], "expected one argument"),
        (["init", "--inference", "invalid"], "invalid choice: 'invalid'"),
        (["discover", "extra"], "unrecognized arguments: extra"),
    ],
)
def test_argparse_failures_exit_two(
    argv: list[str],
    message: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc:
        app.main(argv)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error:" in captured.err
    assert message in captured.err


def test_config_path_init_and_failure_contract(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    user_root = config.user_config_root()
    target = user_root / "platform.yaml"

    assert config_command.main(["path"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == f"{user_root}\nexists: no\n"

    assert app.main(["config", "init"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.startswith(f"Seeded user configuration in {user_root}:\n")
    assert f"  - {target}\n" in captured.out
    assert captured.out.endswith(
        "Review and edit the files, then run `sandboxspec host plan` or `sandboxspec plan` in a project.\n"
    )
    assert target.read_text(encoding="utf-8") == (repo_root / "config/platform.yaml").read_text(encoding="utf-8")
    assert target.stat().st_mode & 0o777 == 0o600

    assert app.main(["config", "path"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == f"{user_root}\nexists: yes\n"

    assert app.main(["config", "init"]) == 5
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"error: user configuration file already exists: {target} (use --force to overwrite)\n"

    assert app.main(["config", "init", "--force"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert f"  - {target}\n" in captured.out

    empty_catalog = tmp_path / "empty-catalog"
    empty_catalog.mkdir()
    monkeypatch.setattr(cli, "catalog_root", lambda: empty_catalog)
    assert app.main(["config", "init", "--force"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"error: shipped catalog file is missing: {empty_catalog / 'config/platform.yaml'}\n"


def test_init_list_scaffold_and_failure_contract(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = tmp_path / "init-demo"
    project.mkdir()
    (project / "pyproject.toml").write_text("[project]\nname = 'init-demo'\n", encoding="utf-8")

    assert app.main(["init", "--dir", str(project), "--list-templates"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Templates:" in captured.out
    assert "[shipped]" in captured.out
    for name in ("base", "python", "golang"):
        assert name in captured.out
    assert not (project / ".sandbox").exists()

    assert init_command.main(["--dir", str(project), "--list-profiles"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Profiles:" in captured.out
    for name in ("base", "local-llm", "local-only", "python"):
        assert name in captured.out
    assert not (project / ".sandbox").exists()

    assert app.main(["init", "--dir", str(project)]) == 0
    captured = capsys.readouterr()
    resolved = project.resolve()
    manifest = resolved / ".sandbox/sandbox.yaml"
    assert captured.err == ""
    assert captured.out.splitlines()[0] == (
        f"Initialized project-owned sandbox config for init-demo in {resolved}"
    )
    assert "  template: python" in captured.out
    assert "  profiles: base, os-packages, opencode, vscode, python, local-llm, local-only" in captured.out
    assert "  inference: local-only (${LLM_ENDPOINT})" in captured.out
    assert "  workspace mount: none" in captured.out
    assert f"  created: {manifest}" in captured.out
    assert f"  created: {resolved / '.sandbox/init-demo.sbxenv.yaml'}" in captured.out
    assert "Next steps from the project directory:" in captured.out
    assert "  sandboxspec plan       # review the provisioning plan" in captured.out
    assert "  sandboxspec provision  # after reviewing the plan and confirming" in captured.out
    assert manifest.is_file()
    env_file = resolved / ".sandbox/init-demo.sbxenv.yaml"
    assert env_file.is_file()
    assert yaml.safe_load(env_file.read_text(encoding="utf-8"))["env"] == {
        "LLM_ENDPOINT": "http://127.0.0.1:11434/v1"
    }

    direct_project = tmp_path / "direct-init"
    direct_project.mkdir()
    (direct_project / "go.mod").write_text("module example.com/direct-init\n", encoding="utf-8")
    assert init_command.main(["--dir", str(direct_project)]) == 0
    captured = capsys.readouterr()
    assert "Initialized project-owned sandbox config for direct-init" in captured.out
    assert "  template: golang" in captured.out

    assert app.main(["init", "--dir", str(project)]) == 5
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"error: workspace is already initialized: {manifest}\n"

    missing = tmp_path / "missing-project"
    assert app.main(["init", "--dir", str(missing)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"error: project directory does not exist: {missing.resolve()}\n"

    bad_template = tmp_path / "bad-template"
    bad_template.mkdir()
    assert app.main(["init", "--dir", str(bad_template), "--template", "no-such-template"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error: template not found: no-such-template" in captured.err

    interactive = tmp_path / "interactive-demo"
    interactive.mkdir()
    monkeypatch.setattr(scaffold, "_interactive_available", lambda: False)
    assert app.main(["init", "--dir", str(interactive), "--interactive"]) == 8
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: interactive mode requires a TTY; pass --template/--profile flags instead\n"
    assert not (interactive / ".sandbox").exists()


def test_host_plan_and_check_contract(
    repo_root: Path,
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native(host_policy=True)

    assert app.main(["host", "plan"]) == 0
    captured = capsys.readouterr()
    plan_text = captured.out
    platform_path = config.platform_config_path(repo_root)
    assert captured.err == ""
    assert "== Host baseline plan ==" in plan_text
    assert f"Configuration: {platform_path} sha256={config.file_sha256(platform_path)}" in plan_text
    assert "Scope: host-global Docker Sandboxes settings" in plan_text
    assert "  ~ model.server.enabled: True -> False (source: default)" in plan_text
    assert "sbx settings set model.server.enabled false" in plan_text
    assert "Independent security assertions:" in plan_text
    assert "  = mandatory baseline currently satisfied" in plan_text
    assert "Daemon restarts are never performed automatically." in plan_text
    digest = plan_digest(plan_text)
    assert f"apply with: --confirm-hash {digest}" in plan_text
    assert ["sbx", "settings", "get", "feature.ssh", "--json"] in native.calls
    assert not any(call[:3] == ["sbx", "settings", "set"] for call in native.calls)
    assert not any(call[:3] == ["sbx", "settings", "unset"] for call in native.calls)

    assert app.main(["host", "plan"]) == 0
    second = capsys.readouterr()
    assert second.err == ""
    assert second.out == plan_text
    assert plan_digest(second.out) == digest

    assert platform_command.main(["plan"]) == 0
    direct = capsys.readouterr()
    assert direct.err == ""
    assert direct.out == plan_text

    assert app.main(["host", "check"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == "Host baseline checks passed.\n"

    assert platform_command.main(["check"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == "Host baseline checks passed.\n"


def test_host_check_reports_policy_and_setting_issues_exit_4(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    install_native(host_policy=False)
    assert app.main(["host", "check"]) == 4
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "[S04] no active global network deny fallback was observed; inspect `sbx policy ls --wide`" in captured.out
    assert "Host baseline checks passed." not in captured.out

    bad_settings = copy.deepcopy(settings_payload())
    for record in bad_settings:
        if record["key"] == "browser.enabled":
            record["value"] = True
    install_native(host_policy=True, settings=bad_settings)
    assert platform_command.main(["check"]) == 4
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "[S03] browser.enabled must be False; observed True (source: override)" in captured.out
    assert (
        "[S03] assertion failed for browser.enabled: expected False, observed True "
        "(effective value differs, source: override)"
    ) in captured.out
    assert "Host baseline checks passed." not in captured.out


def test_host_apply_confirmation_and_success_contract(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native(host_policy=True)
    assert app.main(["host", "plan"]) == 0
    digest = plan_digest(capsys.readouterr().out)

    for argv in (["apply", "--host"], ["host", "apply"]):
        assert app.main(argv) == 8
        captured = capsys.readouterr()
        assert "== Host baseline plan ==" in captured.out
        assert f"plan hash: {digest}" in captured.out
        assert captured.err == (
            "error: interactive confirmation is unavailable; rerun with the exact --confirm-hash\n"
        )

    assert app.main(["apply", "--host", "--confirm-hash", "0" * 64]) == 8
    captured = capsys.readouterr()
    assert "== Host baseline plan ==" in captured.out
    assert captured.err == "error: confirmation hash does not match the current reviewed plan\n"
    assert not any(call[:3] == ["sbx", "settings", "set"] for call in native.calls)
    assert not any(call[:3] == ["sbx", "settings", "unset"] for call in native.calls)

    assert app.main(["apply", "--host", "--confirm-hash", digest]) == 0
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == ""
    assert "== Host baseline plan ==" in output
    assert f"plan hash: {digest}" in output
    assert "\nApplied 1 setting change(s); skipped 9.\n" in output
    assert "Host baseline assertions passed." in output
    assert "A daemon restart is required" not in output

    path = evidence_path(output)
    assert path.is_file()
    evidence = json.loads(path.read_text(encoding="utf-8"))
    platform_path = config.platform_config_path(config.catalog_root())
    assert evidence["schema_version"] == 1
    assert evidence["at"].endswith("Z")
    assert evidence["platform_file_sha256"] == config.file_sha256(platform_path)
    assert evidence["plan_digest"] == digest
    assert evidence["applied"] == [
        {
            "key": "model.server.enabled",
            "action": "set",
            "native_argv": ["sbx", "settings", "set", "model.server.enabled", "false"],
            "requires_restart": False,
        }
    ]
    assert evidence["restart_required"] is False
    assert evidence["post_assertions"] == []
    assert set(evidence["skipped"]) == {
        "feature.ssh",
        "ssh.agentForwardingEnabled",
        "ssh.autoCreate",
        "browser.enabled",
        "clipboard.imagePaste",
        "skills.defaultMode",
        "sandbox.fuse",
        "mounts.allowSensitiveState",
        "env.rememberHostCommands",
    }

    set_calls = [call for call in native.calls if call[:3] == ["sbx", "settings", "set"]]
    assert set_calls == [["sbx", "settings", "set", "model.server.enabled", "false"]]
    assert not any(call[:3] == ["sbx", "settings", "unset"] for call in native.calls)
    record = next(item for item in native.settings if item["key"] == "model.server.enabled")
    assert record["value"] is False
    assert record["source"] == "override"
    journal_path = _state_root() / "journal" / "operations.jsonl"
    events = [json.loads(line)["event"] for line in journal_path.read_text(encoding="utf-8").splitlines()]
    assert "platform.apply" in events


def test_host_apply_rejects_stale_plan_hash(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native(host_policy=True)
    assert app.main(["host", "plan"]) == 0
    old_digest = plan_digest(capsys.readouterr().out)

    for record in native.settings:
        if record["key"] == "model.server.enabled":
            record["value"] = False
            record["source"] = "override"

    assert app.main(["host", "plan"]) == 0
    new_plan = capsys.readouterr().out
    new_digest = plan_digest(new_plan)
    assert new_digest != old_digest
    assert "~ model.server.enabled" not in new_plan

    assert app.main(["apply", "--host", "--confirm-hash", old_digest]) == 8
    captured = capsys.readouterr()
    assert f"plan hash: {new_digest}" in captured.out
    assert captured.err == "error: confirmation hash does not match the current reviewed plan\n"
    assert not any(call[:3] == ["sbx", "settings", "set"] for call in native.calls)


def test_host_plan_capability_error_exits_3(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout="not-json"))
    monkeypatch.setattr(cli, "build_runner", lambda: runner)
    assert app.main(["host", "plan"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: could not parse `sbx settings ls --format json`\n"


def test_platform_command_dispatch_plan_check_apply(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native(host_policy=True)
    assert platform_command.main(["plan"]) == 0
    digest = plan_digest(capsys.readouterr().out)
    assert platform_command.main(["check"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "Host baseline checks passed.\n"
    assert platform_command.main(["apply", "--confirm-hash", digest]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "\nApplied 1 setting change(s); skipped 9.\n" in captured.out
    assert "Host baseline assertions passed." in captured.out
    assert native.calls.count(["sbx", "settings", "set", "model.server.enabled", "false"]) == 1


def test_plan_without_project_uses_host_baseline(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    install_native(host_policy=True)
    assert plan_command.main([]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "== Host baseline plan ==" in captured.out
    assert "== Project provisioning plan ==" not in captured.out


def test_project_plan_contract_and_hash_determinism(
    monkeypatch: pytest.MonkeyPatch,
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    monkeypatch.setenv("PROJECT", "demo-api")

    assert app.main(["plan"]) == 0
    captured = capsys.readouterr()
    plan_text = captured.out
    assert captured.err == ""
    assert "== Project provisioning plan ==" in plan_text
    assert "Project: demo-api" in plan_text
    assert "Guardrail mode: enforced" in plan_text
    assert "Workspace mount: mountless (/home/agent/workspace/demo-api)" in plan_text
    assert "Native environment files:" in plan_text
    assert "  - config/environments/base.sbxenv.yaml sha256=" in plan_text
    assert "  - config/environments/python.sbxenv.yaml sha256=" in plan_text
    assert "  - projects/demo-api.sbxenv.yaml sha256=" in plan_text
    assert "Native `sbx env plan` output:" in plan_text
    assert "ENVIRONMENT\n  Name: demo-api" in plan_text
    assert "Network policy plan for sandbox demo-api:" in plan_text
    assert "OpenCode composed JSON sha256=" in plan_text
    assert "Inference:" in plan_text
    assert "  mode: local-only" in plan_text
    assert "  allow_hosted_data_transfer: false" in plan_text
    assert "  local endpoint: http://127.0.0.1:11434/v1" in plan_text
    assert "Independent composition security assertions:" in plan_text
    assert "  = composition assertions passed" in plan_text
    assert "Existing sandbox: no" in plan_text
    assert "Receipt: absent" in plan_text
    digest = plan_digest(plan_text)
    assert f"apply with: --confirm-hash {digest}" in plan_text
    assert any(call[:3] == ["sbx", "env", "plan"] for call in native.calls)
    assert any(call[:3] == ["sbx", "policy", "ls"] for call in native.calls)
    assert not any(call[:3] == ["sbx", "env", "create"] for call in native.calls)
    assert not any(call[:4] == ["sbx", "policy", "allow", "network"] for call in native.calls)

    assert app.main(["plan"]) == 0
    second = capsys.readouterr()
    assert second.err == ""
    assert second.out == plan_text
    assert plan_digest(second.out) == digest

    assert plan_command.main(["--project", "demo-api"]) == 0
    direct = capsys.readouterr()
    assert direct.err == ""
    assert direct.out == plan_text
    assert plan_digest(direct.out) == digest

    assert app.main(["plan", "--host"]) == 0
    host_out = capsys.readouterr()
    assert host_out.err == ""
    assert "== Host baseline plan ==" in host_out.out
    assert "== Project provisioning plan ==" not in host_out.out


def test_workspace_project_plan_through_cwd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    project_dir = tmp_path / "workspace-demo"
    project_dir.mkdir()
    (project_dir / "pyproject.toml").write_text("[project]\nname = 'workspace-demo'\n", encoding="utf-8")
    assert init_command.main(["--dir", str(project_dir)]) == 0
    capsys.readouterr()

    install_native()
    monkeypatch.chdir(project_dir)
    assert app.main(["plan"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "== Project provisioning plan ==" in captured.out
    assert "Project: workspace-demo" in captured.out
    manifest = project_dir.resolve() / ".sandbox/sandbox.yaml"
    assert f"Project file: {manifest} sha256={config.file_sha256(manifest)}" in captured.out
    assert "Existing sandbox: no" in captured.out
    assert "Receipt: absent" in captured.out
    digest = plan_digest(captured.out)

    assert app.main(["plan"]) == 0
    second = capsys.readouterr()
    assert plan_digest(second.out) == digest

    assert app.main(["plan", "--project", "other-name"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "error: project 'other-name' not found; the workspace manifest declares 'workspace-demo'\n"
    )


@pytest.mark.parametrize("command", ["provision", "reconcile", "verify", "connect", "backup"])
def test_project_commands_require_target_outside_workspace(
    command: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    empty = tmp_path / f"empty-{command}"
    empty.mkdir()
    monkeypatch.chdir(empty)
    assert app.main([command]) == 8
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "error: PROJECT is required or run inside a project containing .sandbox/sandbox.yaml\n"
    )


def test_project_plan_invalid_project_and_native_failure(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    assert app.main(["plan", "--project", "missing-project"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "error: project composition not found: projects/missing-project.yaml or .sandbox/sandbox.yaml\n"
    )
    with pytest.raises(ConfigError, match="project composition not found"):
        plan_command.main(["--project", "missing-project"])
    capsys.readouterr()

    native.env_plan_code = 1
    native.env_plan_stderr = "native plan failed"
    assert app.main(["plan", "--project", "demo-api"]) == 6
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: native environment plan failed (1): native plan failed\n"
    with pytest.raises(RuntimeFailure, match="native environment plan failed"):
        plan_command.main(["--project", "demo-api"])
    capsys.readouterr()


def test_provision_confirmation_errors_and_success_contract(
    install_native: Callable[..., FakeNative],
    plenty_of_disk: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()

    assert app.main(["provision", "--project", "demo-api"]) == 8
    captured = capsys.readouterr()
    assert "== Project provisioning plan ==" in captured.out
    assert captured.err == "error: interactive confirmation is unavailable; rerun with the exact --confirm-hash\n"
    digest = plan_digest(captured.out)
    assert not any(call[:3] == ["sbx", "env", "create"] for call in native.calls)
    assert not (_state_root() / "receipts" / "demo-api.json").exists()

    assert app.main(["provision", "--project", "demo-api", "--native-plan-approved"]) == 8
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: --native-plan-approved requires --confirm-hash for the reviewed plan\n"
    assert not any(call[:3] == ["sbx", "env", "create"] for call in native.calls)

    assert app.main(["provision", "--project", "demo-api", "--confirm-hash", "0" * 64]) == 8
    captured = capsys.readouterr()
    assert "== Project provisioning plan ==" in captured.out
    assert captured.err == "error: confirmation hash does not match the current reviewed plan\n"
    assert not any(call[:3] == ["sbx", "env", "create"] for call in native.calls)

    assert provision_command.main(["--project", "demo-api", "--confirm-hash", digest]) == 0
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == ""
    assert "== Project provisioning plan ==" in output
    assert f"plan hash: {digest}" in output
    assert "\nProvisioned demo-api (sandbox-id-123)." in output
    assert "Live GUI and functional acceptance remain operator-run steps." in output
    assert "WARNING:" not in output
    assert "Inherited/kit policy rules observed" not in output

    create_calls = [call for call in native.calls if call[:3] == ["sbx", "env", "create"]]
    assert len(create_calls) == 1
    create = create_calls[0]
    assert create[:5] == ["sbx", "env", "create", "--name", "demo-api"]
    assert "--force" not in create
    assert not any("--cloud" in token for call in native.calls for token in call)
    assert any(call[:4] == ["sbx", "policy", "allow", "network"] for call in native.calls)
    assert any(call[:4] == ["sbx", "policy", "deny", "network"] for call in native.calls)
    assert any(call[:4] == ["sbx", "policy", "check", "network"] for call in native.calls)
    assert "demo-api" in native.sandboxes

    receipt_path = _state_root() / "receipts" / "demo-api.json"
    assert receipt_path.is_file()
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["schema_version"] == 1
    assert receipt["project"] == "demo-api"
    assert receipt["status"] == "commissioned"
    assert receipt["security_mode"] == "enforced"
    assert receipt["sandbox"] == {"name": "demo-api", "id": "sandbox-id-123"}
    assert receipt["source"]["layout"] == "legacy"
    assert receipt["workspace"] == {"mount": "none", "directory": "/home/agent/workspace/demo-api"}
    assert receipt["connection"] == {"strategy": "desktop-ssh", "host_port": 49375}
    assert receipt["inference"]["mode"] == "local-only"
    assert receipt["inference"]["local"]["endpoint"] == "http://127.0.0.1:11434/v1"
    assert receipt["template"]["name"] == "python"
    assert receipt["opencode"]["files"] == ["config/opencode/base.json", "config/opencode/local.json"]
    owned = receipt["policy"]["owned_rule_ids"]
    assert owned
    assert owned == sorted(owned)
    assert all(rule_id.startswith("added-") for rule_id in owned)
    assert set(receipt["config_hashes"]) == {"project", "environment", "opencode", "template", "network"}
    assert receipt["accepted_warnings"] == []
    assert receipt["kits"] == []

    guest_path = "/home/agent/.config/opencode/opencode.json"
    assert guest_path in native.guest_files
    deployed = json.loads(native.guest_files[guest_path])
    assert deployed["model"] == "local/llama"
    assert deployed["providers"]["local"]["settings"]["baseURL"] == "http://127.0.0.1:11434/v1"
    assert (_state_root() / "evidence" / "opencode-demo-api.json").is_file()

    journal_path = _state_root() / "journal" / "operations.jsonl"
    events = [json.loads(line)["event"] for line in journal_path.read_text(encoding="utf-8").splitlines()]
    assert "provision.start" in events
    assert "provision.complete" in events


def test_provision_conflicts_and_preflight_security_block(
    monkeypatch: pytest.MonkeyPatch,
    install_native: Callable[..., FakeNative],
    plenty_of_disk: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    assert app.main(["provision", "--project", "demo-api"]) == 8
    digest = plan_digest(capsys.readouterr().out)

    assert app.main(["provision", "--project", "demo-api", "--confirm-hash", digest, "--resume"]) == 5
    captured = capsys.readouterr()
    assert captured.err == "error: cannot resume: sandbox 'demo-api' does not exist\n"
    assert not any(call[:3] == ["sbx", "env", "create"] for call in native.calls)

    native.seed_sandbox("demo-api")
    assert app.main(["provision", "--project", "demo-api"]) == 8
    captured = capsys.readouterr()
    assert "Existing sandbox: yes" in captured.out
    existing_digest = plan_digest(captured.out)
    assert existing_digest != digest

    assert app.main(["provision", "--project", "demo-api", "--confirm-hash", existing_digest]) == 5
    captured = capsys.readouterr()
    assert captured.err == (
        "error: sandbox 'demo-api' already exists; use reconciliation, "
        "or `--resume` to finish commissioning an interrupted create\n"
    )
    assert not any(call[:3] == ["sbx", "env", "create"] for call in native.calls)

    bad_settings = copy.deepcopy(settings_payload())
    for record in bad_settings:
        if record["key"] == "browser.enabled":
            record["value"] = True
    native = install_native(settings=bad_settings)
    assert app.main(["provision", "--project", "demo-api"]) == 8
    digest = plan_digest(capsys.readouterr().out)
    assert app.main(["provision", "--project", "demo-api", "--confirm-hash", digest]) == 4
    captured = capsys.readouterr()
    assert captured.err.startswith("error: security assertions failed:\n")
    assert "[S03] browser.enabled must be False; observed True (source: override)" in captured.err
    assert not any(call[:3] == ["sbx", "env", "create"] for call in native.calls)


def test_provision_native_plan_approved_passes_force(
    install_native: Callable[..., FakeNative],
    plenty_of_disk: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    assert app.main(["provision", "--project", "demo-api"]) == 8
    digest = plan_digest(capsys.readouterr().out)
    assert (
        provision_command.main(
            ["--project", "demo-api", "--native-plan-approved", "--confirm-hash", digest]
        )
        == 0
    )
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "\nProvisioned demo-api (sandbox-id-123)." in captured.out
    create_calls = [call for call in native.calls if call[:3] == ["sbx", "env", "create"]]
    assert len(create_calls) == 1
    assert "--force" in create_calls[0]
    assert create_calls[0][:5] == ["sbx", "env", "create", "--name", "demo-api"]


def test_reconcile_confirmation_and_recreation_conflict(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    native.seed_sandbox("demo-api")

    assert app.main(["reconcile", "--project", "demo-api"]) == 8
    captured = capsys.readouterr()
    assert "== Project reconciliation plan ==" in captured.out
    assert "Recreation/migration required:" in captured.out
    assert "no ownership receipt exists for this sandbox" in captured.out
    assert captured.err == "error: interactive confirmation is unavailable; rerun with the exact --confirm-hash\n"
    digest = plan_digest(captured.out)

    with pytest.raises(ConflictError, match="recreation/migration is required"):
        reconcile_command.main(["--project", "demo-api", "--confirm-hash", digest])
    capsys.readouterr()

    assert app.main(["reconcile", "--project", "demo-api", "--confirm-hash", digest]) == 5
    captured = capsys.readouterr()
    assert captured.err == (
        "error: recreation/migration is required; run a verified backup, restore to a new name, "
        "and remove the old environment only after explicit approval\n"
    )
    assert not any(call[:3] == ["sbx", "env", "rm"] for call in native.calls)
    assert not any(call[:3] == ["sbx", "env", "create"] for call in native.calls)


def test_reconcile_success_after_provision_contract(
    install_native: Callable[..., FakeNative],
    plenty_of_disk: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    _provision_demo_api(capsys)
    before_calls = len(native.calls)

    assert app.main(["reconcile", "--project", "demo-api"]) == 8
    captured = capsys.readouterr()
    assert "== Project reconciliation plan ==" in captured.out
    assert "No recreation-required difference detected for supported mutable changes." in captured.out
    assert "This command never runs `sbx env rm` followed by create." in captured.out
    assert captured.err == "error: interactive confirmation is unavailable; rerun with the exact --confirm-hash\n"
    digest = plan_digest(captured.out)

    assert reconcile_command.main(["--project", "demo-api", "--confirm-hash", digest]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "\nReconciled supported mutable changes for demo-api.\n" in captured.out
    new_calls = native.calls[before_calls:]
    assert not any(call[:3] == ["sbx", "env", "create"] for call in new_calls)
    assert not any(call[:3] == ["sbx", "env", "rm"] for call in new_calls)
    assert not any(call[:2] == ["sbx", "stop"] for call in new_calls)

    receipt = json.loads((_state_root() / "receipts" / "demo-api.json").read_text(encoding="utf-8"))
    assert receipt["status"] == "reconciled"
    journal_path = _state_root() / "journal" / "operations.jsonl"
    events = [json.loads(line)["event"] for line in journal_path.read_text(encoding="utf-8").splitlines()]
    assert "reconcile.complete" in events


def test_apply_command_routes_to_reconcile_for_project(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    native.seed_sandbox("demo-api")

    assert app.main(["apply", "--project", "demo-api"]) == 8
    captured = capsys.readouterr()
    assert "== Project reconciliation plan ==" in captured.out
    assert "== Host baseline plan ==" not in captured.out
    assert captured.err == "error: interactive confirmation is unavailable; rerun with the exact --confirm-hash\n"
    digest = plan_digest(captured.out)

    with pytest.raises(ConflictError, match="recreation/migration is required"):
        apply_command.main(["--project", "demo-api", "--confirm-hash", digest])
    capsys.readouterr()

    assert app.main(["apply", "--project", "demo-api", "--confirm-hash", digest]) == 5
    captured = capsys.readouterr()
    assert captured.err.startswith("error: recreation/migration is required;")
    assert not any(call[:3] == ["sbx", "env", "rm"] for call in native.calls)


def test_verify_absent_sandbox_exit_5_and_evidence(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    assert app.main(["verify", "--project", "demo-api"]) == 5
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.startswith("Verification report for demo-api:\n")
    assert "  [FAIL] sandbox identity: sandbox does not exist\n" in captured.out
    path = evidence_path(captured.out)
    assert path.is_file()
    evidence = json.loads(path.read_text(encoding="utf-8"))
    assert evidence["project"] == "demo-api"
    assert evidence["at"].endswith("Z")
    assert evidence["checks"] == [
        {"name": "sandbox identity", "status": "FAIL", "detail": "sandbox does not exist"}
    ]
    assert evidence["warnings"] == []
    assert ["sbx", "ls", "--format", "json"] in native.calls


def test_verify_success_after_provision_contract(
    install_native: Callable[..., FakeNative],
    plenty_of_disk: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    install_native()
    _provision_demo_api(capsys)

    assert verify_command.main(["--project", "demo-api"]) == 0
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == ""
    expected_lines = [
        "Verification report for demo-api:",
        "  [PASS] sandbox identity: demo-api (sandbox-id-123), state running",
        "  [PASS] workspace contract and loopback: no host/runtime mounts; loopback ports only",
        "  [PASS] host baseline: mandatory effective settings satisfied",
        "  [PASS] network policy: no conflicts or managed-rule drift",
        "  [PASS] inherited/kit policy rules: none observed",
        "  [PASS] effective policy decisions: all desired allow/deny decisions match",
        "  [PASS] policy ownership: all effective managed rules are recorded",
        "  [PASS] security mode: receipt matches guardrail mode enforced",
        "  [PASS] workspace contract: none workspace at /home/agent/workspace/demo-api",
        "  [PASS] declared kits: none",
        "  [PASS] configuration drift: project, environment, template and network hashes match the receipt",
        "  [PASS] OpenCode intent: desired OpenCode config hash matches the receipt",
        "  [PASS] guest OpenCode config: managed keys match",
        "  [PASS] composition security: local-only and scope assertions satisfied",
    ]
    for line in expected_lines:
        assert line in output
    assert "[FAIL]" not in output
    assert "[SKIP]" not in output
    assert "WARNING:" not in output

    path = evidence_path(output)
    assert path.is_file()
    evidence = json.loads(path.read_text(encoding="utf-8"))
    assert evidence["project"] == "demo-api"
    assert evidence["checks"]
    assert all(check["status"] == "PASS" for check in evidence["checks"])
    assert evidence["warnings"] == []
    assert evidence["checks"][0]["name"] == "sandbox identity"
    assert evidence["checks"][-1]["name"] == "composition security"


def test_connect_missing_sandbox_and_desktop_strategy_contract(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    assert app.main(["connect", "--project", "demo-api"]) == 5
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: sandbox 'demo-api' does not exist; provision it first\n"

    native.seed_sandbox("demo-api")
    assert connect_command.main(["--project", "demo-api"]) == 0
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == ""
    assert "Sandbox demo-api (sandbox-id-123) is running." in output
    assert "Canonical workspace: /home/agent/workspace/demo-api" in output
    assert "Native desktop SSH strategy selected. No tunnel or service was started." in output
    assert "OpenCode Desktop: add/select the remote SSH host and open the canonical workspace above." in output
    assert "VS Code:" in output
    assert "  code --remote ssh-remote+demo-api.sbx /home/agent/workspace/demo-api" in output
    assert "Terminal:" in output
    assert "  ssh -o ForwardAgent=no demo-api.sbx" in output
    assert "WARNING:" not in output
    assert ["ssh", "-G", "demo-api.sbx"] in native.calls

    native.ssh_stdout = "stricthostkeychecking no\n"
    assert app.main(["connect", "--project", "demo-api"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "  WARNING: no Docker sandbox ProxyCommand was found in the resolved SSH config" in captured.out
    assert "  WARNING: StrictHostKeyChecking is disabled; restore strict host-key verification" in captured.out


def test_connect_managed_service_plan_apply_and_confirmation_contract(
    monkeypatch: pytest.MonkeyPatch,
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    native.seed_sandbox("demo-api")

    assert app.main(["connect", "--project", "demo-api", "--managed-service"]) == 0
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == ""
    assert "Managed service plan (no changes made):" in output
    assert "  sbx exec --no-progress demo-api -- opencode service set hostname 127.0.0.1" in output
    assert "  sbx exec --no-progress demo-api -- opencode service set port 49374" in output
    assert "  sbx exec --no-progress demo-api -- opencode service set remote false" in output
    assert "  sbx exec --no-progress demo-api -- opencode service start" in output
    assert "  sbx exec --no-progress demo-api -- opencode service status" in output
    assert "  # then forward from the Mac:" in output
    assert (
        "  ssh -N -o ForwardAgent=no -o ExitOnForwardFailure=yes "
        "-L 127.0.0.1:49375:127.0.0.1:49374 demo-api.sbx"
    ) in output
    assert not any("service" in call for call in native.calls)

    calls_before = len(native.calls)
    assert app.main(["connect", "--project", "demo-api", "--managed-service", "--apply"]) == 8
    captured = capsys.readouterr()
    assert captured.err == "error: interactive confirmation is unavailable; rerun with the exact --confirm-hash\n"
    assert "Managed service plan" not in captured.out
    assert not any("service" in call for call in native.calls[calls_before:])

    class _Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setattr("builtins.input", lambda _prompt="": "demo-api")
    calls_before = len(native.calls)
    assert connect_command.main(["--project", "demo-api", "--managed-service", "--apply"]) == 0
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == ""
    assert "Configure and start the guest OpenCode background service?" in output
    assert "type this exact value to continue: demo-api" in output
    assert "running" in output
    assert "Do not use `opencode pair --remote`; pair locally only if Desktop SSH is not selected." in output
    new_calls = native.calls[calls_before:]
    expected_calls = [
        ["sbx", "exec", "--no-progress", "demo-api", "--", "opencode", "service", "set", "hostname", "127.0.0.1"],
        ["sbx", "exec", "--no-progress", "demo-api", "--", "opencode", "service", "set", "port", "49374"],
        ["sbx", "exec", "--no-progress", "demo-api", "--", "opencode", "service", "set", "remote", "false"],
        ["sbx", "exec", "--no-progress", "demo-api", "--", "opencode", "service", "start"],
        ["sbx", "exec", "--no-progress", "demo-api", "--", "opencode", "service", "status"],
    ]
    for expected_call in expected_calls:
        assert expected_call in new_calls

    calls_before = len(native.calls)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "wrong")
    with pytest.raises(Cancelled, match="typed confirmation did not match"):
        connect_command.main(["--project", "demo-api", "--managed-service", "--apply"])
    capsys.readouterr()
    assert not any("service" in call for call in native.calls[calls_before:])


def test_backup_host_workspace_and_restore_host_skipped_block(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    project_dir = tmp_path / "host-backup"
    project_dir.mkdir()
    (project_dir / "pyproject.toml").write_text("[project]\nname = 'host-backup'\n", encoding="utf-8")
    assert init_command.main(["--dir", str(project_dir), "--host-workspace"]) == 0
    capsys.readouterr()
    monkeypatch.chdir(project_dir)
    root = project_dir.resolve()

    native = install_native()
    native.seed_sandbox(
        "host-backup",
        workspace=str(root),
        host_mounts=[],
        effective_working_dir=str(root),
    )

    assert app.main(["backup"]) == 8
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == "error: interactive confirmation is unavailable; rerun with the exact --confirm-hash\n"
    assert "== Backup plan ==" in output
    assert "Backup plan (backup ID is generated at apply time)" in output
    assert "  Project: host-backup" in output
    assert "  Sandbox: host-backup (sandbox-id-123), state running" in output
    assert f"  Workspace: {root}" in output
    assert "  Workspace mount: host (source not archived; host owns source)" in output
    assert "  Categories: sessions, configuration" in output
    assert "  Sessions: 0" in output
    assert "Native staging command:" in output
    assert "  workspace source not archived (host-owned); no guest tar or sbx cp source copy" in output
    assert "  native OpenCode session exports (if available)" in output
    assert "  host-generated manifest and category metadata (no source archive)" in output
    digest = plan_digest(output)
    assert not any(call[:2] == ["sbx", "cp"] for call in native.calls)

    assert backup_command.main(["--confirm-hash", digest]) == 0
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == ""
    match = re.search(r"^Backup complete: (.+)$", output, re.MULTILINE)
    assert match is not None, output
    backup_id = match.group(1).strip()
    backup_dir = printed_path(output, "Directory: ")
    assert backup_id.startswith("host-backup-")
    assert "\nArchive: not created (host-owned workspace source skipped)\n" in output
    assert "\nSessions exported: 0\n" in output
    assert "Restore status: not-run. A checksum is not a tested recovery." in output

    manifest = json.loads((backup_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 1
    assert manifest["backup_id"] == backup_id
    assert manifest["project"] == "host-backup"
    assert manifest["workspace_backup"] == "host-skipped"
    assert manifest["archive"] is None
    assert manifest["categories_included"] == ["sessions", "configuration"]
    assert manifest["sessions"] == {"count": 0, "ids": [], "path": None}
    assert manifest["git"] is None
    assert manifest["complete"] is True
    assert manifest["restore_test_status"] == "not-run"

    index = json.loads((_state_root() / "backups" / "index.json").read_text(encoding="utf-8"))
    assert len(index) == 1
    assert index[0]["backup_id"] == backup_id
    assert index[0]["project"] == "host-backup"
    assert index[0]["path"] == str(backup_dir)
    assert index[0]["complete"] is True
    assert index[0]["restore_test_status"] == "not-run"

    receipt = json.loads((_state_root() / "receipts" / "host-backup.json").read_text(encoding="utf-8"))
    assert receipt["project"] == "host-backup"
    assert receipt["last_backup"]["backup_id"] == backup_id
    assert receipt["last_backup"]["path"] == str(backup_dir)
    assert receipt["last_backup"]["complete"] is True
    assert receipt["last_backup"]["workspace_backup"] == "host-skipped"

    assert app.main(["restore", "--project", "demo-go", "--backup", backup_id]) == 4
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "error: restore is not available for host-skipped backups: no source archive exists; "
        "restore source from the host repository or VCS and restore only mountless backups\n"
    )


def test_backup_insufficient_space_exits_7(
    install_native: Callable[..., FakeNative],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    native.seed_sandbox("demo-api")
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _path: SimpleNamespace(total=2 * _GIB, used=1 * _GIB, free=1 * _GIB),
    )
    assert app.main(["backup", "--project", "demo-api"]) == 7
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: insufficient free space for staging: 1.0 GiB\n"
    assert not any(call[:2] == ["sbx", "cp"] for call in native.calls)


def test_backup_mountless_archive_manifest_contract(
    install_native: Callable[..., FakeNative],
    plenty_of_disk: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()
    native.seed_sandbox("demo-api")

    assert app.main(["backup", "--project", "demo-api"]) == 8
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == "error: interactive confirmation is unavailable; rerun with the exact --confirm-hash\n"
    assert "== Backup plan ==" in output
    assert "  Project: demo-api" in output
    assert "  Workspace mount: mountless" in output
    assert "  Categories: source, git, sessions, configuration" in output
    assert "  Sessions: 0" in output
    assert "  guest tar (read-only workspace) -> sbx cp -> host staging" in output
    assert "  host-generated manifest, SHA-256 hashes and archive safety validation" in output
    digest = plan_digest(output)

    assert backup_command.main(["--project", "demo-api", "--confirm-hash", digest]) == 0
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == ""
    match = re.search(r"^Backup complete: (.+)$", output, re.MULTILINE)
    assert match is not None, output
    backup_id = match.group(1).strip()
    backup_dir = printed_path(output, "Directory: ")
    assert backup_id.startswith("demo-api-")
    archive_match = re.search(r"^Archive sha256: ([0-9a-f]{64})$", output, re.MULTILINE)
    assert archive_match is not None, output
    archive_sha = archive_match.group(1)
    assert "\nSessions exported: 0\n" in output
    assert "Restore status: not-run. A checksum is not a tested recovery." in output

    archive = backup_dir / "backup.tar.gz"
    assert archive.is_file()
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == archive_sha
    manifest = json.loads((backup_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 1
    assert manifest["backup_id"] == backup_id
    assert manifest["project"] == "demo-api"
    assert manifest["workspace_backup"] == "guest-archive"
    assert manifest["categories_included"] == ["source", "git", "sessions", "configuration"]
    assert manifest["archive"] == {
        "path": "backup.tar.gz",
        "sha256": archive_sha,
        "compressed_bytes": archive.stat().st_size,
        "members": 1,
    }
    assert manifest["sessions"] == {"count": 0, "ids": [], "path": None}
    assert manifest["git"] == {"branch": None, "head": None, "dirty": None}
    assert manifest["complete"] is True
    assert manifest["restore_test_status"] == "not-run"

    assert any(call[:4] == ["sbx", "exec", "--no-progress", "demo-api"] and "tar" in call for call in native.calls)
    assert any(call[:2] == ["sbx", "cp"] for call in native.calls)
    receipt = json.loads((_state_root() / "receipts" / "demo-api.json").read_text(encoding="utf-8"))
    assert receipt["last_backup"]["backup_id"] == backup_id
    assert receipt["last_backup"]["path"] == str(backup_dir)
    assert receipt["last_backup"]["workspace_backup"] == "guest-archive"


def test_restore_validation_and_success_contract(
    install_native: Callable[..., FakeNative],
    plenty_of_disk: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()

    assert app.main(["restore", "--project", "demo-go"]) == 8
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: BACKUP is required\n"

    assert app.main(["restore", "--project", "demo-go", "--backup", "missing-backup-1"]) == 5
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: backup is not in the local index: missing-backup-1\n"

    native.seed_sandbox("demo-api")
    backup_id, backup_dir = _create_mountless_backup(capsys)

    assert app.main(["restore", "--project", "demo-api", "--backup", backup_id]) == 4
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: restore must target a different project name in v1\n"

    assert app.main(["restore", "--project", "demo-go", "--backup", backup_id]) == 8
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == "error: interactive confirmation is unavailable; rerun with the exact --confirm-hash\n"
    assert "== Restore plan ==" in output
    assert f"Restore backup {backup_id}" in output
    assert "Source project: demo-api" in output
    assert "Target project: demo-go" in output
    assert "Target workspace: /home/agent/workspace/demo-go" in output
    assert f"Archive: {backup_dir}/backup.tar.gz" in output
    assert "Native target environment plan:" in output
    assert "ENVIRONMENT\n  Name: demo-go" in output
    assert "Restore re-applies current trusted policy and configuration, not old policy." in output
    assert "Archived files are validated on the host and extracted only inside the guest workspace." in output
    digest = plan_digest(output)
    assert "demo-go" not in native.sandboxes

    assert restore_command.main(["--project", "demo-go", "--backup", backup_id, "--confirm-hash", digest]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert f"\nRestored {backup_id} into demo-go (sandbox-id-123)." in captured.out
    assert "Restore is not verified until tests, hashes and application checks pass." in captured.out
    assert "demo-go" in native.sandboxes

    receipt = json.loads((_state_root() / "receipts" / "demo-go.json").read_text(encoding="utf-8"))
    assert receipt["project"] == "demo-go"
    assert receipt["status"] == "restored-unverified"
    assert receipt["sandbox"] == {"name": "demo-go", "id": "sandbox-id-123"}
    assert receipt["restore"]["backup_id"] == backup_id
    assert receipt["restore"]["source_project"] == "demo-api"
    assert receipt["restore"]["session_count"] == 0
    assert receipt["source"]["layout"] == "legacy"
    assert receipt["security_mode"] == "enforced"
    assert any(call[:5] == ["sbx", "env", "create", "--name", "demo-go"] for call in native.calls)
    assert any(
        call[:2] == ["sbx", "cp"] and call[2] == str(backup_dir / "backup.tar.gz") for call in native.calls
    )

    assert app.main(["restore", "--project", "demo-go", "--backup", backup_id]) == 5
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: target sandbox already exists: demo-go\n"


def test_remove_validation_gate_and_success_contract(
    install_native: Callable[..., FakeNative],
    plenty_of_disk: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = install_native()

    assert app.main(["remove", "--project", "demo-api"]) == 5
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: sandbox 'demo-api' does not exist\n"

    native.seed_sandbox("demo-api")
    assert app.main(["remove", "--project", "demo-api"]) == 4
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "error: removal is blocked by backup safety:\n- no complete backup is registered for this project\n"
    )
    assert not any(call[:2] == ["sbx", "stop"] for call in native.calls)

    backup_id, backup_dir = _create_mountless_backup(capsys)

    assert app.main(["remove", "--project", "demo-api"]) == 4
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "error: removal is blocked by backup safety:\n- latest backup has not passed a restore test\n"
    )

    assert app.main(["remove", "--project", "demo-api", "--acknowledge-unverified"]) == 8
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == "error: interactive confirmation is unavailable; rerun with the exact --confirm-hash\n"
    assert "== Removal plan ==" in output
    assert "Removal plan for demo-api" in output
    assert "  Native identity: demo-api (sandbox-id-123), state running" in output
    assert f"  Latest backup: {backup_id}" in output
    assert "  Override: latest backup has not passed a restore test" in output
    assert "  Native commands: sbx stop NAME; sbx env rm --name NAME <explicit files>" in output
    assert "  Global credential bindings are not pruned automatically." in output
    digest = plan_digest(output)
    assert not any(call[:2] == ["sbx", "stop"] for call in native.calls)

    assert (
        remove_command.main(
            ["--project", "demo-api", "--acknowledge-unverified", "--confirm-hash", digest]
        )
        == 0
    )
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "\nRemoved demo-api. Backups and audit evidence were retained." in captured.out
    assert "demo-api" not in native.sandboxes
    assert ["sbx", "stop", "demo-api"] in native.calls
    rm_calls = [call for call in native.calls if call[:3] == ["sbx", "env", "rm"]]
    assert len(rm_calls) == 1
    assert rm_calls[0][:5] == ["sbx", "env", "rm", "--name", "demo-api"]

    receipt = json.loads((_state_root() / "receipts" / "demo-api.json").read_text(encoding="utf-8"))
    assert receipt["status"] == "removed"
    assert receipt["sandbox"] == {"name": "demo-api", "id": "sandbox-id-123"}
    assert receipt["removed_at"].endswith("Z")
    assert receipt["last_backup"]["backup_id"] == backup_id
    assert backup_dir.exists()
    journal_path = _state_root() / "journal" / "operations.jsonl"
    events = [json.loads(line)["event"] for line in journal_path.read_text(encoding="utf-8").splitlines()]
    assert "remove.complete" in events


def test_discover_command_evidence_and_redaction_contract(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "sk-1234567890abcdefghij"

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv == ["sbx", "version"]:
            raise CapabilityError("native sbx unavailable")
        if argv == ["sbx", "settings", "ls", "--format", "json"]:
            return result(argv, stdout=json.dumps([{"key": "token", "value": "sbx-cs-abcdefghij"}]))
        if argv == ["sbx", "policy", "ls", "--json"]:
            return result(argv, stdout=json.dumps({"rules": [{"id": secret}]}))
        if argv == ["sbx", "ls", "--format", "json"]:
            return result(argv, stdout="[]")
        if argv == ["uname", "-m"]:
            return result(argv, stdout="arm64\n")
        if argv == ["sw_vers"]:
            return result(argv, stdout="{malformed\n")
        return result(argv, stdout="ok\n")

    runner = FakeRunner(handler)
    monkeypatch.setattr(cli, "build_runner", lambda: runner)

    assert discover_command.main([]) == 0
    captured = capsys.readouterr()
    output = captured.out
    assert captured.err == ""
    path = printed_path(output, "Read-only discovery evidence written to ")
    assert path.is_file()
    evidence = json.loads(path.read_text(encoding="utf-8"))
    assert evidence["read_only"] is True
    assert evidence["at"].endswith("Z")
    assert len(evidence["commands"]) == len(discover_command.COMMANDS)
    assert evidence["commands"][0] == {
        "argv": ["uname", "-m"],
        "returncode": 0,
        "stdout": "arm64\n",
        "stderr": "",
    }
    version = next(item for item in evidence["commands"] if item["argv"] == ["sbx", "version"])
    assert version == {"argv": ["sbx", "version"], "status": "unavailable", "error": "native sbx unavailable"}
    settings_record = next(
        item for item in evidence["commands"] if item["argv"] == ["sbx", "settings", "ls", "--format", "json"]
    )
    assert settings_record["parsed"] == [{"key": "token", "value": "<redacted>"}]
    policy_record = next(item for item in evidence["commands"] if item["argv"] == ["sbx", "policy", "ls", "--json"])
    assert policy_record["parsed"] == {"rules": [{"id": "<redacted>"}]}
    sw_record = next(item for item in evidence["commands"] if item["argv"] == ["sw_vers"])
    assert sw_record["stdout"] == "{malformed\n"
    assert "parsed" not in sw_record
    raw_evidence = path.read_text(encoding="utf-8")
    assert secret not in raw_evidence
    assert "sbx-cs-abcdefghij" not in raw_evidence
    assert "<redacted>" in raw_evidence
    assert "unavailable  sbx version" in output
    assert "uname -m" in output
    assert "No settings, policies, secrets, sandboxes or sessions were changed." in output


def test_discover_app_entrypoint_writes_evidence(
    install_native: Callable[..., FakeNative],
    capsys: pytest.CaptureFixture[str],
) -> None:
    install_native()
    assert app.main(["discover"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Read-only discovery evidence written to " in captured.out
    path = printed_path(captured.out, "Read-only discovery evidence written to ")
    assert path.is_file()
    evidence = json.loads(path.read_text(encoding="utf-8"))
    assert evidence["read_only"] is True
    assert len(evidence["commands"]) == len(discover_command.COMMANDS)
