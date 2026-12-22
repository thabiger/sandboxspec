"""Focused tests for the discovery/user-config services, adapters and thin commands."""

from __future__ import annotations

import ast
import dataclasses
import json
import logging
import stat
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any

import pytest

from sandboxspec import bootstrap, config
from sandboxspec.adapters.capability_probe import CapabilityProbe
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.adapters.workspace_files import WorkspaceFiles
from sandboxspec.domain.errors import CapabilityError, ConfigError, ConflictError, RuntimeFailure
from sandboxspec.domain.operations import (
    CommandFailureMode,
    CommandOptions,
    UserConfigSeedMode,
)
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.commands import config as config_command
from sandboxspec.entrypoints.commands import discover as discover_command
from sandboxspec.services import discover_capabilities as discover_module
from sandboxspec.services import manage_user_config as manage_module
from sandboxspec.services.discover_capabilities import COMMANDS, DiscoverCapabilitiesService
from sandboxspec.services.manage_user_config import (
    ManageUserConfigPorts,
    ManageUserConfigService,
    UserConfigLocation,
)
from sandboxspec.services.ports import (
    CapabilityProbeGateway,
    WorkspaceFilesGateway,
)
from tests.fake_runner import FakeRunner, result

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_SAMPLE_VALUE = "sk-1234567890abcdefghij"
_FIXED_MOMENT = datetime(2031, 2, 3, 4, 5, 6, tzinfo=UTC)
_FIXED_TIMESTAMP = "2031-02-03T04:05:06Z"
_FIXED_COMPACT = "2031-02-03T040506Z"


def fixed_clock() -> datetime:
    return _FIXED_MOMENT


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
            if node.module == "sandboxspec":
                modules.update(f"sandboxspec.{alias.name}" for alias in node.names)
    return modules


def _sandbox_imports(path: Path) -> set[str]:
    return {name for name in _imports(path) if name.startswith("sandboxspec.")}


def _stdlib_only(imports: set[str]) -> bool:
    external = {name for name in imports if not name.startswith("sandboxspec.")}
    return all(
        name == "__future__" or name.split(".", 1)[0] in sys.stdlib_module_names
        for name in external
    )


class _FakeProbe:
    def __init__(self, handler: Callable[[tuple[str, ...]], Any]) -> None:
        self.handler = handler
        self.calls: list[tuple[str, ...]] = []

    def run(self, argv: tuple[str, ...]) -> Any:
        self.calls.append(tuple(argv))
        return self.handler(tuple(argv))


def _ports(catalog_root: Path | None, user_root: Path) -> ManageUserConfigPorts:
    return ManageUserConfigPorts(
        files=WorkspaceFiles(),
        catalog_root=catalog_root,
        user_config_root=user_root,
    )


def _discover_evidence_and_probe() -> tuple[dict[str, object], _FakeProbe]:
    settings_payload = [
        {
            "key": "token",
            "value": "sbx-cs-abcdefghij",
            "nested": {
                "Token": "hidden",
                "items": [{"SECRET": "hidden-too"}, {"ok": "plain"}, 3, True, None],
            },
        }
    ]
    payloads: dict[tuple[str, ...], dict[str, Any]] = {
        ("uname", "-m"): {"stdout": "arm64\n"},
        ("sw_vers",): {"stdout": "{malformed\n"},
        ("sbx", "settings", "ls", "--format", "json"): {"stdout": json.dumps(settings_payload)},
        ("sbx", "policy", "ls", "--json"): {
            "stdout": json.dumps({"rules": [{"id": _SAMPLE_VALUE}]})
        },
        ("code", "--version"): {"stdout": "a" * 20050},
        ("opencode", "--version"): {"stderr": "b" * 5050},
        ("sbx", "env", "--help"): {"stderr": f"failed with {_SAMPLE_VALUE}"},
    }

    def handler(argv: tuple[str, ...]) -> Any:
        return result(argv, **payloads.get(argv, {"stdout": "ok\n"}))

    probe = _FakeProbe(handler)
    evidence = DiscoverCapabilitiesService(probe, clock=fixed_clock).discover()
    return evidence, probe


def _discover_command_runner() -> FakeRunner:
    payloads: dict[tuple[str, ...], dict[str, Any]] = {
        ("sbx", "settings", "ls", "--format", "json"): {
            "stdout": json.dumps([{"token": "sbx-cs-abcdefghij", "value": "hidden"}])
        },
        ("ssh", "-V"): {"code": 3, "stderr": "no ssh\n"},
    }

    def handler(argv: list[str], _kwargs: dict[str, Any]) -> Any:
        if argv == ["sbx", "version"]:
            raise CapabilityError("native sbx unavailable")
        return result(argv, **payloads.get(tuple(argv), {"stdout": "ok\n"}))

    return FakeRunner(handler)


def _run_discover_main(
    monkeypatch: pytest.MonkeyPatch,
    state_path: Path,
) -> Path:
    runner = _discover_command_runner()
    settings = dataclasses.replace(
        config.AppSettings.from_environ({"SANDBOXSPEC_STATE": str(state_path)}),
        clock=fixed_clock,
    )
    app = bootstrap.build_app(settings, runner_factory=lambda: runner)
    with bootstrap.settings_scope(settings), bootstrap.use_app(app):
        assert discover_command.main([]) == 0
    return state_path / "evidence" / f"discover-{_FIXED_COMPACT}.json"


def test_service_adapter_and_presentation_import_boundaries() -> None:
    discover_imports = _imports(_ROOT / "services" / "discover_capabilities.py")
    assert _sandbox_imports(_ROOT / "services" / "discover_capabilities.py") <= {
        "sandboxspec.domain.errors",
        "sandboxspec.domain.secrets",
        "sandboxspec.services.ports",
    }
    assert _stdlib_only(discover_imports)
    assert not discover_imports & {
        "sandboxspec.config",
        "sandboxspec.bootstrap",
        "sandboxspec.adapters",
        "sandboxspec.entrypoints",
        "yaml",
        "subprocess",
        "socket",
        "urllib",
        "os",
        "shutil",
        "tempfile",
    }

    manage_imports = _imports(_ROOT / "services" / "manage_user_config.py")
    assert _sandbox_imports(_ROOT / "services" / "manage_user_config.py") <= {
        "sandboxspec.domain.errors",
        "sandboxspec.domain.operations",
        "sandboxspec.services.ports",
    }
    assert _stdlib_only(manage_imports)
    assert not manage_imports & {
        "sandboxspec.config",
        "sandboxspec.bootstrap",
        "sandboxspec.adapters",
        "sandboxspec.entrypoints",
    }

    probe_imports = _imports(_ROOT / "adapters" / "capability_probe.py")
    assert _sandbox_imports(_ROOT / "adapters" / "capability_probe.py") <= {
        "sandboxspec.domain.operations",
        "sandboxspec.services.ports",
    }
    assert _stdlib_only(probe_imports)
    assert not probe_imports & {"sandboxspec.config", "sandboxspec.entrypoints"}

    workspace_imports = _imports(_ROOT / "adapters" / "workspace_files.py")
    assert _sandbox_imports(_ROOT / "adapters" / "workspace_files.py") <= {
        "sandboxspec.domain",
        "sandboxspec.domain.errors",
        "sandboxspec.domain.values",
        "sandboxspec.services.ports",
    }
    assert not workspace_imports & {
        "sandboxspec.config",
        "sandboxspec.services",
        "sandboxspec.entrypoints",
        "sandboxspec.bootstrap",
    }

    presentation_imports = _imports(_ROOT / "entrypoints" / "presentation.py")
    assert not any(
        name.startswith(
            (
                "sandboxspec.adapters",
                "sandboxspec.config",
                "sandboxspec.services",
                "sandboxspec.bootstrap",
            )
        )
        for name in presentation_imports
    )


def test_thin_command_import_boundaries() -> None:
    discover_path = _ROOT / "entrypoints" / "commands" / "discover.py"
    discover_imports = _imports(discover_path)
    assert {name for name in discover_imports if name.startswith("sandboxspec.")} <= {
        "sandboxspec.bootstrap",
        "sandboxspec.entrypoints",
        "sandboxspec.entrypoints.cli",
        "sandboxspec.entrypoints.presentation",
        "sandboxspec.services.discover_capabilities",
        "sandboxspec.services.ports",
    }
    discover_text = discover_path.read_text(encoding="utf-8")
    assert "sandboxspec.adapters" not in discover_text
    assert "sandboxspec.config" not in discover_text
    assert "sandboxspec.runner" not in discover_text
    assert "sandboxspec.state" not in discover_text
    assert '"sbx"' not in discover_text
    assert "json.loads" not in discover_text
    assert "_redact_json" not in discover_text

    config_path = _ROOT / "entrypoints" / "commands" / "config.py"
    config_imports = _imports(config_path)
    assert {name for name in config_imports if name.startswith("sandboxspec.")} <= {
        "sandboxspec.bootstrap",
        "sandboxspec.domain.operations",
        "sandboxspec.entrypoints",
        "sandboxspec.entrypoints.cli",
        "sandboxspec.entrypoints.presentation",
    }
    config_text = config_path.read_text(encoding="utf-8")
    assert "sandboxspec.config" not in config_text
    assert "sandboxspec.adapters" not in config_text
    assert "sandboxspec.domain.errors" not in config_text
    assert "_seed_user_config" not in config_text
    assert "ConfigError" not in config_text
    assert "ConflictError" not in config_text

    assert discover_command.COMMANDS is discover_module.COMMANDS
    assert len(discover_command.COMMANDS) == 16


def test_capability_probe_adapter_exact_command_and_error_propagation() -> None:
    calls: list[tuple[list[str], dict[str, object]]] = []
    completed = result(["uname", "-m"], stdout="arm64\n")

    def handler(argv: list[str], kwargs: dict[str, object]) -> Any:
        calls.append((list(argv), dict(kwargs)))
        return completed

    probe = CapabilityProbe(FakeRunner(handler))
    assert isinstance(probe, CapabilityProbeGateway)
    assert probe.run(("uname", "-m")) is completed
    assert calls == [
        (
            ["uname", "-m"],
            {"options": CommandOptions(timeout=60, failure_mode=CommandFailureMode.RETURN)},
        )
    ]

    capability_error = CapabilityError("native tool missing")

    def unavailable(_argv: list[str], _kwargs: dict[str, object]) -> Any:
        raise capability_error

    with pytest.raises(CapabilityError) as raised:
        CapabilityProbe(FakeRunner(unavailable)).run(("sbx", "version"))
    assert raised.value is capability_error

    runtime_error = RuntimeFailure("command timed out: uname -m")

    def timeout(_argv: list[str], _kwargs: dict[str, object]) -> Any:
        raise runtime_error

    with pytest.raises(RuntimeFailure) as raised_runtime:
        CapabilityProbe(FakeRunner(timeout)).run(("uname", "-m"))
    assert raised_runtime.value is runtime_error


def test_discover_service_records_shape_and_truncation() -> None:
    evidence, probe = _discover_evidence_and_probe()
    assert list(evidence) == ["at", "read_only", "commands"]
    assert evidence["at"] == _FIXED_TIMESTAMP
    assert evidence["read_only"] is True
    records = evidence["commands"]
    assert isinstance(records, list)
    assert probe.calls == list(COMMANDS)
    assert [record["argv"] for record in records] == [list(argv) for argv in COMMANDS]

    uname = records[0]
    assert list(uname) == ["argv", "returncode", "stdout", "stderr"]
    assert uname == {
        "argv": ["uname", "-m"],
        "returncode": 0,
        "stdout": "arm64\n",
        "stderr": "",
    }
    sw_vers = records[1]
    assert sw_vers["stdout"] == "{malformed\n"
    assert "parsed" not in sw_vers

    code = next(record for record in records if record["argv"] == ["code", "--version"])
    assert code["stdout"] == "a" * 20000
    assert "parsed" not in code
    opencode = next(record for record in records if record["argv"] == ["opencode", "--version"])
    assert opencode["stderr"] == "b" * 5000
    env_help = next(record for record in records if record["argv"] == ["sbx", "env", "--help"])
    assert _SAMPLE_VALUE not in env_help["stderr"]
    assert "<redacted>" in env_help["stderr"]


def test_discover_service_redacts_json_fields_and_serialized_evidence() -> None:
    evidence, _probe = _discover_evidence_and_probe()
    records = evidence["commands"]
    assert isinstance(records, list)
    settings = next(
        record
        for record in records
        if record["argv"] == ["sbx", "settings", "ls", "--format", "json"]
    )
    assert list(settings) == ["argv", "returncode", "stdout", "stderr", "parsed"]
    assert settings["parsed"] == [
        {
            "key": "token",
            "value": "<redacted>",
            "nested": {
                "Token": "<redacted>",
                "items": [{"SECRET": "<redacted>"}, {"ok": "plain"}, 3, True, None],
            },
        }
    ]
    assert "sbx-cs-abcdefghij" not in settings["stdout"]
    policy = next(
        record for record in records if record["argv"] == ["sbx", "policy", "ls", "--json"]
    )
    assert policy["parsed"] == {"rules": [{"id": "<redacted>"}]}
    assert _SAMPLE_VALUE not in policy["stdout"]
    serialized = json.dumps(evidence)
    assert _SAMPLE_VALUE not in serialized
    assert "sbx-cs-abcdefghij" not in serialized


def test_discover_service_json_helpers_exact_rules() -> None:
    redacted = discover_module._redact_json(
        {
            "value": "a",
            "SECRET": "b",
            "placeholder": "c",
            "password": "d",
            "token": "e",
            "keep": "plain",
            "nested": [{"token": "x"}, _SAMPLE_VALUE, 3, False, None],
        }
    )
    assert redacted == {
        "value": "<redacted>",
        "SECRET": "<redacted>",
        "placeholder": "<redacted>",
        "password": "<redacted>",
        "token": "<redacted>",
        "keep": "plain",
        "nested": [{"token": "<redacted>"}, "<redacted>", 3, False, None],
    }
    assert discover_module._redact_json(_SAMPLE_VALUE) == "<redacted>"
    assert discover_module._redact_json(7) == 7

    assert discover_module._parse_maybe_json(result(["x"], stdout="")) is None
    assert discover_module._parse_maybe_json(result(["x"], stdout="   \n")) is None
    assert discover_module._parse_maybe_json(result(["x"], stdout="42")) is None
    assert discover_module._parse_maybe_json(result(["x"], stdout="true")) is None
    assert discover_module._parse_maybe_json(result(["x"], stdout="[1, 2]")) == [1, 2]
    assert discover_module._parse_maybe_json(result(["x"], stdout=' {"a": 1} ')) == {"a": 1}
    assert discover_module._parse_maybe_json(result(["x"], stdout="{malformed")) is None
    assert discover_module._parse_maybe_json(result(["x"], stdout="[malformed")) is None


def test_discover_service_unavailable_redacts_log_and_preserves_raw_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = _SAMPLE_VALUE
    error = CapabilityError(f"native sbx unavailable with {secret}")

    def handler(argv: tuple[str, ...]) -> Any:
        if argv == ("sbx", "version"):
            raise error
        return result(argv, stdout="ok\n")

    probe = _FakeProbe(handler)
    service = DiscoverCapabilitiesService(probe, clock=fixed_clock)
    caplog.set_level(logging.INFO, logger="sandboxspec.services.discover_capabilities")
    evidence = service.discover()
    records = evidence["commands"]
    assert isinstance(records, list)
    assert len(records) == len(COMMANDS)
    assert probe.calls == list(COMMANDS)
    unavailable = next(record for record in records if record["argv"] == ["sbx", "version"])
    assert unavailable == {
        "argv": ["sbx", "version"],
        "status": "unavailable",
        "error": f"native sbx unavailable with {secret}",
    }
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.services.discover_capabilities"
    ]
    assert any(
        "capability probe unavailable: argv=sbx version error=" in message for message in messages
    )
    assert all(secret not in message for message in messages)
    assert any("<redacted>" in message for message in messages)


def test_discover_service_propagates_runtime_failure() -> None:
    calls: list[tuple[str, ...]] = []

    def handler(argv: tuple[str, ...]) -> Any:
        calls.append(argv)
        if argv == ("sbx", "version"):
            raise RuntimeFailure("command timed out: sbx version")
        return result(argv)

    service = DiscoverCapabilitiesService(_FakeProbe(handler), clock=fixed_clock)
    with pytest.raises(RuntimeFailure, match="command timed out: sbx version"):
        service.discover()
    assert calls == [("uname", "-m"), ("sw_vers",), ("sbx", "version")]


def test_discover_service_timestamp_state_precedence_and_clock_validation() -> None:
    probe = _FakeProbe(result)

    class _State:
        def __init__(self) -> None:
            self.calls = 0

        def now(self) -> str:
            self.calls += 1
            return "2030-01-02T03:04:05Z"

    fake_state = _State()

    def bad_clock() -> datetime:
        raise AssertionError("state clock should win")

    service = DiscoverCapabilitiesService(probe, state=fake_state, clock=bad_clock)
    assert service.discover()["at"] == "2030-01-02T03:04:05Z"
    assert fake_state.calls == 1

    def offset_clock() -> datetime:
        return datetime(2031, 2, 3, 6, 5, 6, tzinfo=timezone(timedelta(hours=2)))

    offset_service = DiscoverCapabilitiesService(probe, clock=offset_clock)
    assert offset_service.discover()["at"] == _FIXED_TIMESTAMP

    naive_moment = datetime(2031, 2, 3, 4, 5, 6, tzinfo=UTC).replace(tzinfo=None)
    naive_service = DiscoverCapabilitiesService(probe, clock=lambda: naive_moment)
    with pytest.raises(ConfigError, match="clock must return a timezone-aware UTC datetime"):
        naive_service.discover()

    class _NoOffset(tzinfo):
        def utcoffset(self, _dt: datetime | None) -> timedelta | None:
            return None

    no_offset_service = DiscoverCapabilitiesService(
        probe, clock=lambda: datetime(2031, 2, 3, 4, 5, 6, tzinfo=_NoOffset())
    )
    with pytest.raises(ConfigError, match="clock must return a timezone-aware UTC datetime"):
        no_offset_service.discover()

    default_service = DiscoverCapabilitiesService(probe)
    assert default_service.discover()["at"].endswith("Z")


def test_presentation_discover_and_config_helpers_exact_lines() -> None:
    records = [
        {"argv": ["uname", "-m"], "returncode": 0},
        {"argv": ["sbx", "version"], "status": "unavailable"},
        {"argv": ["sbx", "--token", _SAMPLE_VALUE], "returncode": 3},
    ]
    lines = presentation.format_discover_evidence_lines(Path("/example/evidence.json"), records)
    assert lines == [
        "Read-only discovery evidence written to /example/evidence.json",
        "    0  uname -m",
        "  unavailable  sbx version",
        "    3  sbx --token <redacted>",
        "",
        "No settings, policies, secrets, sandboxes or sessions were changed.",
    ]

    root = Path("/example/user-config")
    assert presentation.format_config_path_output(root, exists=False) == [
        "/example/user-config",
        "exists: no",
    ]
    assert presentation.format_config_path_output(root, exists=True) == [
        "/example/user-config",
        "exists: yes",
    ]
    target = root / "platform.yaml"
    assert presentation.format_config_seed_output(root, [target]) == [
        "Seeded user configuration in /example/user-config:",
        "  - /example/user-config/platform.yaml",
        "Review and edit the files, then run `sandboxspec host plan` or "
        "`sandboxspec plan` in a project.",
    ]


def test_bootstrap_discover_wiring_and_state_timestamp(isolated_state: Path) -> None:
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout="ok\n"))
    probe = bootstrap.build_capability_probe(runner)
    assert isinstance(probe, CapabilityProbe)
    assert isinstance(probe, CapabilityProbeGateway)
    settings = dataclasses.replace(
        config.AppSettings.from_environ({"SANDBOXSPEC_STATE": str(isolated_state)}),
        clock=fixed_clock,
    )
    state = StateStore(
        isolated_state,
        repo_root=isolated_state.parent / "repo",
        settings=settings,
    )
    service = bootstrap.build_discover_capabilities_service(runner=runner, state=state)
    assert isinstance(service, DiscoverCapabilitiesService)
    evidence = service.discover()
    assert evidence["at"] == _FIXED_TIMESTAMP
    assert len(evidence["commands"]) == len(COMMANDS)


def test_thin_discover_command_prints_exact_evidence_output(
    isolated_state: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    expected_path = _run_discover_main(monkeypatch, isolated_state)
    captured = capsys.readouterr()
    expected_lines = [
        f"Read-only discovery evidence written to {expected_path}",
        *(f"  {0:>3}  {' '.join(argv)}" for argv in COMMANDS),
        "",
        "No settings, policies, secrets, sandboxes or sessions were changed.",
    ]
    index_version = COMMANDS.index(("sbx", "version"))
    expected_lines[1 + index_version] = "  unavailable  sbx version"
    index_ssh = COMMANDS.index(("ssh", "-V"))
    expected_lines[1 + index_ssh] = "    3  ssh -V"
    assert captured.err == ""
    assert captured.out == "\n".join(expected_lines) + "\n"


def test_thin_discover_command_writes_evidence_and_logs(
    isolated_state: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="sandboxspec.entrypoints.commands.discover")
    expected_path = _run_discover_main(monkeypatch, isolated_state)
    capsys.readouterr()
    assert expected_path.is_file()
    written = json.loads(expected_path.read_text(encoding="utf-8"))
    assert written["at"] == _FIXED_TIMESTAMP
    assert written["read_only"] is True
    assert len(written["commands"]) == len(COMMANDS)
    version = next(record for record in written["commands"] if record["argv"] == ["sbx", "version"])
    assert version == {
        "argv": ["sbx", "version"],
        "status": "unavailable",
        "error": "native sbx unavailable",
    }
    settings_record = next(
        record
        for record in written["commands"]
        if record["argv"] == ["sbx", "settings", "ls", "--format", "json"]
    )
    assert settings_record["parsed"] == [{"token": "<redacted>", "value": "<redacted>"}]
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.entrypoints.commands.discover"
    ]
    assert f"discovery evidence written: path={expected_path} commands={len(COMMANDS)}" in messages


def test_discover_legacy_wrapper_uses_settings_clock_and_state(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def handler(argv: list[str], _kwargs: dict[str, Any]) -> Any:
        if argv == ["sbx", "version"]:
            raise CapabilityError(f"missing {_SAMPLE_VALUE}")
        return result(argv, stdout="ok\n")

    runner = FakeRunner(handler)
    settings = dataclasses.replace(config.AppSettings.from_environ({}), clock=fixed_clock)
    caplog.set_level(logging.INFO, logger="sandboxspec.services.discover_capabilities")
    with bootstrap.settings_scope(settings):
        evidence = discover_command.discover(runner)
    assert evidence["at"] == _FIXED_TIMESTAMP
    assert len(evidence["commands"]) == len(COMMANDS)

    class _State:
        def now(self) -> str:
            return "2030-05-06T07:08:09Z"

    state = _State()
    monkeypatch.setattr(
        bootstrap, "current_settings", lambda: (_ for _ in ()).throw(AssertionError("unused"))
    )
    evidence_state = discover_command.discover(runner, state=state)
    assert evidence_state["at"] == "2030-05-06T07:08:09Z"
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.services.discover_capabilities"
    ]
    assert all(_SAMPLE_VALUE not in message for message in messages)
    assert any("capability probe unavailable: argv=sbx version" in message for message in messages)


def test_workspace_files_adapter_config_copy_permissions_and_errors(tmp_path: Path) -> None:
    files = WorkspaceFiles()
    assert isinstance(files, WorkspaceFilesGateway)
    source = tmp_path / "catalog" / "config" / "platform.yaml"
    target = tmp_path / "user" / "platform.yaml"
    missing = tmp_path / "missing" / "platform.yaml"
    with pytest.raises(ConfigError) as missing_exc:
        files.copy_config_file(missing, target)
    assert str(missing_exc.value) == f"shipped catalog file is missing: {missing}"
    assert not target.exists()
    assert not target.parent.exists()

    directory_source = tmp_path / "directory-source"
    directory_source.mkdir()
    with pytest.raises(ConfigError) as directory_exc:
        files.copy_config_file(directory_source, target)
    assert str(directory_exc.value) == (f"shipped catalog file is missing: {directory_source}")

    assert files.is_file(source) is False
    source.parent.mkdir(parents=True)
    source.write_text("first: café\n", encoding="utf-8")
    assert files.is_file(source) is True
    files.copy_config_file(source, target)
    assert target.read_text(encoding="utf-8") == "first: café\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700

    source.write_text("second: value\n", encoding="utf-8")
    files.copy_config_file(source, target)
    assert target.read_text(encoding="utf-8") == "second: value\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_manage_user_config_service_locate_and_seed(tmp_path: Path) -> None:
    catalog = tmp_path / "catalog"
    source = catalog / "config" / "platform.yaml"
    source.parent.mkdir(parents=True)
    source.write_text("schema_version: 1\nrun: first\n", encoding="utf-8")
    user_root = tmp_path / "user-config"
    service = ManageUserConfigService(_ports(catalog, user_root))
    assert service.user_config_root == user_root
    assert service.locate() == UserConfigLocation(root=user_root, exists=False)
    user_root.mkdir(parents=True)
    assert service.locate() == UserConfigLocation(root=user_root, exists=True)
    user_root.rmdir()

    target = user_root / "platform.yaml"
    created = service.seed(mode=UserConfigSeedMode.REFUSE_EXISTING)
    assert created == [target]
    assert target.read_text(encoding="utf-8") == "schema_version: 1\nrun: first\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700


def test_manage_user_config_service_conflict_force_missing_and_no_catalog(
    tmp_path: Path,
) -> None:
    catalog = tmp_path / "catalog"
    source = catalog / "config" / "platform.yaml"
    source.parent.mkdir(parents=True)
    source.write_text("schema_version: 1\nrun: first\n", encoding="utf-8")
    user_root = tmp_path / "user-config"
    service = ManageUserConfigService(_ports(catalog, user_root))
    target = user_root / "platform.yaml"
    assert service.seed(mode=UserConfigSeedMode.REFUSE_EXISTING) == [target]

    source.write_text("schema_version: 1\nrun: changed\n", encoding="utf-8")
    with pytest.raises(ConflictError) as conflict:
        service.seed(mode=UserConfigSeedMode.REFUSE_EXISTING)
    assert str(conflict.value) == (
        f"user configuration file already exists: {target} (use --force to overwrite)"
    )
    assert target.read_text(encoding="utf-8") == "schema_version: 1\nrun: first\n"
    assert service.seed(mode=UserConfigSeedMode.OVERWRITE) == [target]
    assert target.read_text(encoding="utf-8") == "schema_version: 1\nrun: changed\n"

    source.unlink()
    with pytest.raises(ConflictError):
        service.seed(mode=UserConfigSeedMode.REFUSE_EXISTING)
    with pytest.raises(ConfigError) as missing_exc:
        service.seed(mode=UserConfigSeedMode.OVERWRITE)
    assert str(missing_exc.value) == f"shipped catalog file is missing: {source}"

    service_without_catalog = ManageUserConfigService(_ports(None, user_root))
    with pytest.raises(ConfigError, match="catalog root is required"):
        service_without_catalog.seed(mode=UserConfigSeedMode.REFUSE_EXISTING)


def test_manage_user_config_service_partial_write_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    catalog = tmp_path / "catalog"
    first_source = catalog / "config" / "a.yaml"
    second_source = catalog / "config" / "b.yaml"
    first_source.parent.mkdir(parents=True)
    first_source.write_text("a: 1\n", encoding="utf-8")
    user_root = tmp_path / "user-config"
    monkeypatch.setattr(manage_module, "_USER_FILES", ("a.yaml", "b.yaml"))
    service = ManageUserConfigService(_ports(catalog, user_root))
    with pytest.raises(ConfigError) as exc:
        service.seed(mode=UserConfigSeedMode.REFUSE_EXISTING)
    assert str(exc.value) == f"shipped catalog file is missing: {second_source}"
    assert (user_root / "a.yaml").read_text(encoding="utf-8") == "a: 1\n"
    assert not (user_root / "b.yaml").exists()


def test_config_command_path_init_and_force_flow(
    repo_root: Path,
    isolated_user_config: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    user_root = config.user_config_root()
    assert user_root == isolated_user_config
    target = user_root / "platform.yaml"

    assert config_command.main(["path"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == f"{user_root}\nexists: no\n"

    assert config_command.main(["init"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.startswith(f"Seeded user configuration in {user_root}:\n")
    assert f"  - {target}\n" in captured.out
    assert captured.out.endswith(
        "Review and edit the files, then run `sandboxspec host plan` or "
        "`sandboxspec plan` in a project.\n"
    )
    source_text = (repo_root / "config" / "platform.yaml").read_text(encoding="utf-8")
    assert target.read_text(encoding="utf-8") == source_text
    assert stat.S_IMODE(target.stat().st_mode) == 0o600

    assert config_command.main(["path"]) == 0
    captured = capsys.readouterr()
    assert captured.out == f"{user_root}\nexists: yes\n"

    with pytest.raises(ConflictError) as conflict:
        config_command.main(["init"])
    assert str(conflict.value) == (
        f"user configuration file already exists: {target} (use --force to overwrite)"
    )
    target.write_text("custom: true\n", encoding="utf-8")
    assert config_command.main(["init", "--force"]) == 0
    assert target.read_text(encoding="utf-8") == source_text


def test_config_command_missing_catalog(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    empty_catalog = tmp_path / "empty-catalog"
    empty_catalog.mkdir()
    settings = bootstrap.load_settings()
    app = bootstrap.build_app(settings, catalog_root_factory=lambda: empty_catalog)
    with (
        bootstrap.settings_scope(settings),
        bootstrap.use_app(app),
        pytest.raises(ConfigError) as missing,
    ):
        config_command.main(["init"])
    assert str(missing.value) == (
        f"shipped catalog file is missing: {empty_catalog / 'config' / 'platform.yaml'}"
    )


def test_config_command_argparse_errors(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as missing_command:
        config_command.main([])
    assert missing_command.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "the following arguments are required: command" in captured.err

    with pytest.raises(SystemExit) as init_help:
        config_command.main(["init", "--help"])
    assert init_help.value.code == 0
    captured = capsys.readouterr()
    assert "usage:" in captured.out
    assert "--force" in captured.out
    assert captured.err == ""

    with pytest.raises(SystemExit) as path_help:
        config_command.main(["path", "--help"])
    assert path_help.value.code == 0
    captured = capsys.readouterr()
    assert "usage:" in captured.out
    assert captured.err == ""

    with pytest.raises(SystemExit) as invalid:
        config_command.main(["unknown"])
    assert invalid.value.code == 2
    captured = capsys.readouterr()
    assert "invalid choice: 'unknown'" in captured.err


def test_bootstrap_manage_user_config_wiring_and_path_without_catalog_validation(
    repo_root: Path,
    tmp_path: Path,
    isolated_user_config: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ports = bootstrap.build_manage_user_config_ports(repo_root)
    assert isinstance(ports, ManageUserConfigPorts)
    assert isinstance(ports.files, WorkspaceFiles)
    assert ports.catalog_root == repo_root
    assert ports.user_config_root == config.user_config_root()
    service = bootstrap.build_manage_user_config_service(catalog_root=repo_root)
    assert isinstance(service, ManageUserConfigService)
    assert service.user_config_root == isolated_user_config
    assert service.locate() == UserConfigLocation(root=isolated_user_config, exists=False)

    missing_catalog = tmp_path / "missing-catalog"
    monkeypatch.setenv("SANDBOXSPEC_CATALOG", str(missing_catalog))
    path_service = bootstrap.build_manage_user_config_service()
    assert isinstance(path_service, ManageUserConfigService)
    assert path_service.locate() == UserConfigLocation(root=isolated_user_config, exists=False)
    assert config_command.main(["path"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == f"{isolated_user_config}\nexists: no\n"
    with pytest.raises(ConfigError, match=r"catalog root is missing config/platform\.yaml"):
        config_command.main(["init"])
