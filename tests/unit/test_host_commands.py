"""Focused tests for thin host commands and bootstrap wiring."""

from __future__ import annotations

import ast
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec import bootstrap, config
from sandboxspec.domain.errors import Cancelled, CapabilityError
from sandboxspec.domain.plan import Plan
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.commands import host as platform_command
from tests.fake_runner import FakeRunner, result, settings_payload

FIXED_MOMENT = datetime(2031, 2, 3, 4, 5, 6, tzinfo=UTC)
FIXED_TIMESTAMP = "2031-02-03T04:05:06Z"
_SAMPLE_VALUE = "sk-abcdefghijklmnopqrstuvwxyz"
GLOBAL_DENY = {
    "id": "default-deny-all",
    "name": "default-deny-all",
    "policy_id": "default-deny-all",
    "scope": "global",
    "applies_to": "all",
    "resource_type": "network",
    "decision": "deny",
    "resources": ["**"],
    "protocols": ["tcp", "udp"],
    "origin": "local",
    "layer": "local",
    "status": "active",
    "editable": False,
    "sandbox_id": None,
}


def _import_edges(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    edges: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            edges.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            if node.module == "sandboxspec":
                edges.update(f"sandboxspec.{alias.name}" for alias in node.names)
            else:
                edges.add(node.module)
    return edges


def test_host_command_has_no_orchestration_helpers_or_inner_imports() -> None:
    path = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "sandboxspec"
        / "entrypoints"
        / "commands"
        / "host.py"
    )
    source = path.read_text(encoding="utf-8")
    for helper in ("_collect", "_plan_text", "_host_policy_issues"):
        assert not hasattr(platform_command, helper)
        assert helper not in source
    for public in ("main", "main_plan", "main_check", "main_apply"):
        assert hasattr(platform_command, public)
    edges = _import_edges(path)
    forbidden_prefixes = (
        "sandboxspec.adapters",
        "sandboxspec.config",
        "sandboxspec.domain",
        "sandboxspec.policy",
        "sandboxspec.security",
        "sandboxspec.settings",
        "sandboxspec.state",
    )
    assert edges
    for edge in edges:
        assert not edge.startswith(forbidden_prefixes), edge
    assert "sandboxspec.bootstrap" in edges
    assert "sandboxspec.entrypoints.cli" in edges


class _FakeService:
    def __init__(
        self,
        planned: Any,
        *,
        issues: list[Any] | None = None,
        result_value: Any = None,
    ) -> None:
        self.planned = planned
        self.issues = issues or []
        self.result_value = result_value
        self.plan_calls = 0
        self.check_calls = 0
        self.apply_calls: list[Any] = []

    def plan(self) -> Any:
        self.plan_calls += 1
        return self.planned

    def check(self) -> list[Any]:
        self.check_calls += 1
        return self.issues

    def apply(self, approved: Any) -> Any:
        self.apply_calls.append(approved)
        return self.result_value


def _planned() -> Any:
    plan = Plan("Host baseline plan", "reviewed body", "d" * 64)
    return SimpleNamespace(
        plan=plan,
        changes=(object(),),
        issues=(),
        platform=object(),
        platform_path=Path("/catalog/config/platform.yaml"),
        platform_sha256="a" * 64,
    )


def _install_fake_service(
    monkeypatch: pytest.MonkeyPatch,
    service: _FakeService,
) -> list[Any]:
    seen_runners: list[Any] = []
    sentinel_runner = object()
    monkeypatch.setattr(bootstrap, "build_runner", lambda _settings: sentinel_runner)

    def builder(_settings: object, *, runner: Any = None) -> _FakeService:
        seen_runners.append(runner)
        return service

    monkeypatch.setattr(bootstrap, "build_host_baseline_service", builder)
    return seen_runners


def test_command_plan_check_and_apply_format_service_results(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    planned = _planned()
    apply_result = SimpleNamespace(
        plan_digest=planned.plan.digest,
        applied=[object()],
        skipped=[object(), object()],
        restart_required=False,
        post_issues=[],
        evidence_path=Path("/state/evidence/platform-apply-2031-02-03T040506Z.json"),
    )
    service = _FakeService(planned, result_value=apply_result)
    seen_runners = _install_fake_service(monkeypatch, service)

    assert platform_command.main_plan([]) == 0
    captured = capsys.readouterr()
    assert (
        captured.out
        == presentation.format_plan(
            planned.plan.title, planned.plan.body, digest=planned.plan.digest
        )
        + "\n"
    )
    assert captured.err == ""
    assert service.plan_calls == 1

    assert platform_command.main_check([]) == 0
    captured = capsys.readouterr()
    assert captured.out == "Host baseline checks passed.\n"
    assert service.check_calls == 1

    assert platform_command.main_apply(["--confirm-hash", planned.plan.digest]) == 0
    captured = capsys.readouterr()
    assert captured.out == (
        presentation.format_plan(planned.plan.title, planned.plan.body, digest=planned.plan.digest)
        + "\n"
        + "\nApplied 1 setting change(s); skipped 2.\n"
        "Evidence: /state/evidence/platform-apply-2031-02-03T040506Z.json\n"
        "Host baseline assertions passed.\n"
    )
    assert captured.err == ""
    assert service.apply_calls == [planned]
    assert seen_runners == [seen_runners[0], seen_runners[0], seen_runners[0]]
    assert seen_runners[0] is not None


def test_command_check_and_apply_map_post_issues_to_exit_4(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    issue = SimpleNamespace(code="S04", message="no active global network deny fallback")
    planned = _planned()
    apply_result = SimpleNamespace(
        plan_digest=planned.plan.digest,
        applied=[object()],
        skipped=[],
        restart_required=True,
        post_issues=[issue],
        evidence_path="/state/evidence/e.json",
    )
    service = _FakeService(planned, issues=[issue], result_value=apply_result)
    _install_fake_service(monkeypatch, service)

    assert platform_command.main_check([]) == 4
    captured = capsys.readouterr()
    assert captured.out == "[S04] no active global network deny fallback\n"
    assert captured.err == ""

    assert platform_command.main_apply(["--confirm-hash", planned.plan.digest]) == 4
    captured = capsys.readouterr()
    assert captured.out.endswith(
        "\nApplied 1 setting change(s); skipped 0.\n"
        "Evidence: /state/evidence/e.json\n"
        "A daemon restart is required: review the affected projects, then run "
        "`sbx daemon restart`.\n"
        "[S04] no active global network deny fallback\n"
    )
    assert "Host baseline assertions passed." not in captured.out


def test_command_apply_confirmation_stays_in_entrypoint(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    planned = _planned()
    service = _FakeService(planned, result_value=SimpleNamespace())
    _install_fake_service(monkeypatch, service)

    with pytest.raises(Cancelled) as excinfo:
        platform_command.main_apply(["--confirm-hash", "0" * 64])
    assert str(excinfo.value) == "confirmation hash does not match the current reviewed plan"
    captured = capsys.readouterr()
    assert (
        captured.out
        == presentation.format_plan(
            planned.plan.title, planned.plan.body, digest=planned.plan.digest
        )
        + "\n"
    )
    assert service.apply_calls == []


def _bootstrap_settings(tmp_path: Path, repo_root: Path) -> config.AppSettings:
    base = config.AppSettings.from_environ(
        {
            "SANDBOXSPEC_CATALOG": str(repo_root),
            "SANDBOXSPEC_CONFIG": str(tmp_path / "user-config"),
            "SANDBOXSPEC_STATE": str(tmp_path / "state"),
        }
    )
    return config.AppSettings(
        catalog_override=base.catalog_override,
        config_override=base.config_override,
        xdg_config_home=base.xdg_config_home,
        state_override=base.state_override,
        xdg_state_home=base.xdg_state_home,
        project=base.project,
        backup=base.backup,
        term=base.term,
        path_env=base.path_env,
        base_env=base.base_env,
        command_timeout=base.command_timeout,
        clock=lambda: FIXED_MOMENT,
    )


class _HostFake:
    def __init__(
        self,
        rules: list[dict[str, Any]],
        records: list[dict[str, Any]],
    ) -> None:
        self.rules = rules
        self.records = {item["key"]: dict(item) for item in records}

    def handle(self, argv: list[str], _kwargs: dict[str, Any]):
        if argv == ["sbx", "settings", "ls", "--format", "json"]:
            return self._list_settings(argv)
        if argv[:3] == ["sbx", "settings", "get"]:
            return self._get_setting(argv)
        if argv[:3] == ["sbx", "settings", "set"]:
            return self._set_setting(argv)
        if argv == ["sbx", "policy", "ls", "--json"]:
            return result(argv, stdout=json.dumps({"rules": self.rules}))
        raise AssertionError(argv)

    def _list_settings(self, argv: list[str]):
        visible = [record for key, record in self.records.items() if key != "feature.ssh"]
        return result(argv, stdout=json.dumps(visible))

    def _get_setting(self, argv: list[str]):
        record = self.records.get(argv[3])
        if record is None:
            return result(argv, 1, stderr=f"unknown setting: {argv[3]}")
        return result(argv, stdout=json.dumps(record))

    def _set_setting(self, argv: list[str]):
        record = self.records[argv[3]]
        raw = argv[4]
        if record["type"] == "bool":
            value: Any = raw == "true"
        elif record["type"] == "int":
            value = int(raw)
        elif record["type"] == "json":
            value = json.loads(raw)
        else:
            value = raw
        record["value"] = value
        record["source"] = "override"
        return result(argv)


def _host_runner(
    *,
    policy_rules: list[dict[str, Any]] | None = None,
    settings_records: list[dict[str, Any]] | None = None,
) -> FakeRunner:
    rules = list(policy_rules if policy_rules is not None else [GLOBAL_DENY])
    records = settings_records if settings_records is not None else settings_payload()
    return FakeRunner(_HostFake(rules, records).handle)


def test_bootstrap_host_baseline_service_wires_real_ports_with_fake_runner(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _bootstrap_settings(tmp_path, repo_root)
    runner = _host_runner()
    monkeypatch.setattr(bootstrap, "build_runner", lambda resolved: runner)
    service = bootstrap.build_host_baseline_service(settings)

    planned = service.plan()
    platform_path = repo_root / "config" / "platform.yaml"
    assert planned.platform_path == platform_path
    assert planned.platform_sha256 == config.file_sha256(platform_path)
    assert planned.issues == ()
    assert f"sha256={config.file_sha256(platform_path)}" in planned.plan.body
    assert service.check() == []

    applied = service.apply(planned)
    evidence_path = tmp_path / "state" / "evidence" / "platform-apply-2031-02-03T040506Z.json"
    assert applied.evidence_path == evidence_path
    assert evidence_path.is_file()
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence["at"] == FIXED_TIMESTAMP
    assert evidence["plan_digest"] == planned.plan.digest
    assert evidence["platform_file_sha256"] == config.file_sha256(platform_path)
    journal = (tmp_path / "state" / "journal" / "operations.jsonl").read_text(encoding="utf-8")
    event = json.loads(journal.splitlines()[0])
    assert event["event"] == "platform.apply"
    assert event["details"] == {"evidence": str(evidence_path), "applied": 1}


def test_bootstrap_host_baseline_service_uses_injected_runner_without_building(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _bootstrap_settings(tmp_path, repo_root)
    runner = _host_runner()

    def fail_build(_resolved: config.AppSettings) -> Any:
        raise AssertionError("runner should be injected")

    monkeypatch.setattr(bootstrap, "build_runner", fail_build)
    service = bootstrap.build_host_baseline_service(settings, runner=runner)
    assert service.check() == []


def test_bootstrap_policy_provider_preserves_s04_messages_and_redacted_warning(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = _bootstrap_settings(tmp_path, repo_root)
    missing_policy = bootstrap.build_host_baseline_service(
        settings, runner=_host_runner(policy_rules=[])
    )
    issues = missing_policy.check()
    assert [(issue.code, issue.message) for issue in issues] == [
        (
            "S04",
            "no active global network deny fallback was observed; inspect `sbx policy ls --wide`",
        )
    ]

    def failing_handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv == ["sbx", "settings", "ls", "--format", "json"]:
            return result(argv, stdout=json.dumps(settings_payload()))
        if argv == ["sbx", "policy", "ls", "--json"]:
            raise CapabilityError(f"policy inspect failed with {_SAMPLE_VALUE}")
        raise AssertionError(argv)

    failing = bootstrap.build_host_baseline_service(settings, runner=FakeRunner(failing_handler))
    caplog.set_level(logging.WARNING)
    issues = failing.check()
    assert issues[0].code == "S04"
    assert (
        issues[0].message
        == f"could not inspect native policy: policy inspect failed with {_SAMPLE_VALUE}"
    )
    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.bootstrap" and record.levelno == logging.WARNING
    ]
    assert len(warnings) == 1
    assert "could not inspect native policy for host baseline: error=" in warnings[0]
    assert "<redacted>" in warnings[0]
    assert _SAMPLE_VALUE not in warnings[0]
