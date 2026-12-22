"""Focused tests for guest template rules, adapter, service and presentation."""

from __future__ import annotations

import ast
import dataclasses
import inspect
import json
import logging
import sys
from pathlib import Path, PurePosixPath

import pytest

from sandboxspec.adapters import sbx_guest
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.domain import opencode as opencode_domain
from sandboxspec.domain import templates as template_domain
from sandboxspec.domain.catalog import (
    TemplateCheckSpec,
    TemplatePackagesSpec,
    TemplateRecipeSpec,
    TemplateSpec,
)
from sandboxspec.domain.errors import (
    BackupError,
    CapabilityError,
    ConfigError,
    ConflictError,
    RuntimeFailure,
    SecurityBlock,
)
from sandboxspec.domain.secrets import redact_text
from sandboxspec.entrypoints import presentation
from sandboxspec.services import ports
from sandboxspec.services.guest_bootstrap import GuestBootstrapService
from tests.fake_runner import FakeRunner, result

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_GUEST_TMP = PurePosixPath("/").joinpath("tmp")
_GUEST_PATH = "/home/agent/.config/opencode/opencode.json"
_BACKUP_PATH = _GUEST_PATH + ".sandboxspec.bak"
_SAMPLE_VALUE = "sk-1234567890abcdefghijkl"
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


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
            if node.module == "sandboxspec":
                modules.update(f"sandboxspec.{alias.name}" for alias in node.names)
    return modules


def _valid_guest(**overrides: object) -> template_domain.GuestInfo:
    values: dict[str, object] = {
        "user": "agent",
        "uid": "1000",
        "home": "/home/agent",
        "cwd": "/home/agent/workspace",
        "arch": "aarch64",
        "os_id": "debian",
        "os_version": "13",
        "os_pretty": "Debian GNU/Linux 13 (trixie)",
        "tools": {
            "python3": "/usr/bin/python3",
            "go": "",
            "docker": "/usr/bin/docker",
            "vim": "/usr/bin/vim",
            "git": "/usr/bin/git",
        },
    }
    values.update(overrides)
    return template_domain.GuestInfo(**values)  # type: ignore[arg-type]


def _guest_tmp(name: str) -> str:
    return f"{_GUEST_TMP}/{name}"


def _check(*argv: str) -> TemplateCheckSpec:
    return TemplateCheckSpec(argv)


def _recipe(user: str, *argv: str) -> TemplateRecipeSpec:
    return TemplateRecipeSpec(argv, user=user)


def _template(
    *,
    extends: tuple[str, ...] = (),
    packages: tuple[str, ...] = (),
    checks: tuple[TemplateCheckSpec, ...] = (),
    recipes: tuple[TemplateRecipeSpec, ...] = (),
    profiles: tuple[str, ...] = (),
) -> TemplateSpec:
    return TemplateSpec(
        schema_version=1,
        description="test template",
        extends=extends,
        packages=TemplatePackagesSpec(apt=packages),
        checks=checks,
        recipes=recipes,
        recommended_profiles=profiles,
    )


class _FakeCatalog:
    def __init__(self, templates: dict[str, TemplateSpec]) -> None:
        self.templates = templates
        self.project_roots: list[tuple[str, object]] = []

    def template(self, reference: str, project_root: str | Path | None = None) -> TemplateSpec:
        self.project_roots.append((reference, project_root))
        return self.templates[reference]


class _FakeGateway:
    def __init__(
        self,
        guest_info: template_domain.GuestInfo,
        *,
        fail: bool = False,
        checks: list[dict[str, str]] | None = None,
    ) -> None:
        self.guest_info = guest_info
        self.fail = fail
        self.checks = checks or []
        self.events: list[tuple[str, str]] = []
        self.plans: list[template_domain.BootstrapPlan] = []

    def probe(self, sandbox: str) -> template_domain.GuestInfo:
        self.events.append(("probe", sandbox))
        return self.guest_info

    def run_bootstrap(
        self, sandbox: str, plan: template_domain.BootstrapPlan
    ) -> template_domain.BootstrapResult:
        self.events.append(("run_bootstrap", sandbox))
        self.plans.append(plan)
        if self.fail:
            raise RuntimeFailure("bootstrap failed")
        return template_domain.BootstrapResult(guest=plan.guest, checks=list(self.checks))


def _guest_command(argv: list[str]) -> list[str]:
    if "--" not in argv:
        return []
    return argv[argv.index("--") + 1 :]


def test_domain_modules_are_pure() -> None:
    template_imports = _imports(_ROOT / "domain/templates.py")
    sandbox_imports = {name for name in template_imports if name.startswith("sandboxspec.")}
    assert sandbox_imports <= {
        "sandboxspec.domain.catalog",
        "sandboxspec.domain.errors",
    }
    assert not template_imports & {
        "json",
        "logging",
        "os",
        "shutil",
        "subprocess",
        "tarfile",
        "yaml",
    }
    opencode_imports = _imports(_ROOT / "domain/opencode.py")
    opencode_sandbox = {name for name in opencode_imports if name.startswith("sandboxspec.")}
    assert all(name.startswith("sandboxspec.domain") for name in opencode_sandbox)
    assert not opencode_imports & {
        "sandboxspec.config",
        "sandboxspec.adapters",
        "sandboxspec.services",
        "sandboxspec.entrypoints",
        "sandboxspec.opencode",
        "json",
        "logging",
        "os",
        "pathlib",
        "shutil",
        "subprocess",
        "tarfile",
        "yaml",
    }
    external_imports = opencode_imports - opencode_sandbox
    assert all(
        name == "__future__" or name.split(".")[0] in sys.stdlib_module_names
        for name in external_imports
    )


def test_service_adapter_and_presentation_import_boundaries() -> None:
    service_imports = _imports(_ROOT / "services/guest_bootstrap.py")
    service_sandbox = {name for name in service_imports if name.startswith("sandboxspec.")}
    assert service_sandbox <= {
        "sandboxspec.domain.templates",
        "sandboxspec.services.ports",
    }
    assert not service_imports & {
        "sandboxspec.config",
        "sandboxspec.adapters",
        "sandboxspec.entrypoints",
        "sandboxspec.guest",
    }
    adapter_imports = _imports(_ROOT / "adapters/sbx_guest.py")
    assert not adapter_imports & {
        "sandboxspec.config",
        "sandboxspec.guest",
        "sandboxspec.opencode",
        "sandboxspec.recovery",
        "sandboxspec.project",
    }
    adapter_sandbox = {name for name in adapter_imports if name.startswith("sandboxspec.")}
    assert all(
        name.startswith(("sandboxspec.adapters", "sandboxspec.domain", "sandboxspec.services"))
        for name in adapter_sandbox
    )
    presentation_imports = _imports(_ROOT / "entrypoints/presentation.py")
    assert "sandboxspec.adapters" not in presentation_imports
    assert "sandboxspec.config" not in presentation_imports
    assert "sandboxspec.adapters.sbx_guest" not in presentation_imports


def test_production_consumers_no_longer_import_guest_shim() -> None:
    consumers = [
        "bootstrap.py",
        "adapters/opencode_store.py",
        "adapters/ssh_config.py",
        "services/backup_project.py",
        "services/connect_project.py",
        "services/project_commissioning.py",
        "services/provision_project.py",
        "services/reconcile_project.py",
        "services/restore_project.py",
        "services/verify_project.py",
        "entrypoints/commands/connect.py",
        "entrypoints/commands/init.py",
        "entrypoints/commands/restore.py",
    ]
    for relative in consumers:
        imports = _imports(_ROOT / relative)
        assert "sandboxspec.guest" not in imports, relative
    assert "sandboxspec.adapters.sbx_guest" in _imports(_ROOT / "bootstrap.py")
    for relative in (
        "services/backup_project.py",
        "services/connect_project.py",
        "services/project_commissioning.py",
        "services/provision_project.py",
        "services/reconcile_project.py",
        "services/restore_project.py",
        "services/verify_project.py",
        "entrypoints/commands/connect.py",
        "entrypoints/commands/restore.py",
    ):
        assert "sandboxspec.adapters.sbx_guest" not in _imports(_ROOT / relative), relative


def test_domain_template_chain_order_dedup_and_cycle() -> None:
    checks = [_check("a"), _check("b"), _check("c")]
    recipes = [
        _recipe("agent", "r1"),
        _recipe("root", "shared"),
        _recipe("agent", "r2"),
    ]
    templates = {
        "base": _template(
            packages=("base-pkg", "dup"),
            checks=(checks[0], checks[1]),
            recipes=(recipes[0], recipes[1]),
            profiles=("p1", "shared"),
        ),
        "parent": _template(
            extends=("base",),
            packages=("dup", "parent-pkg"),
            checks=(checks[1], checks[2]),
            recipes=(recipes[1], recipes[2]),
            profiles=("shared", "p2"),
        ),
        "child": _template(
            extends=("parent",),
            packages=("child-pkg",),
            checks=(checks[2],),
            recipes=(recipes[2],),
            profiles=("p2", "p3"),
        ),
        "a": _template(extends=("b",)),
        "b": _template(extends=("a",)),
    }
    catalog = _FakeCatalog(templates)
    chain = template_domain.load_template_chain(catalog, "child", project_root="/workspace/project")
    assert chain.order == ["base", "parent", "child"]
    assert chain.packages == ["base-pkg", "dup", "parent-pkg", "child-pkg"]
    assert [check.argv for check in chain.checks] == [
        ("a",),
        ("b",),
        ("c",),
    ]
    assert [recipe.argv for recipe in chain.recipes] == [
        ("r1",),
        ("shared",),
        ("r2",),
    ]
    assert chain.recommended_profiles == ["p1", "shared", "p2", "p3"]
    assert catalog.project_roots[0] == ("child", "/workspace/project")
    assert (
        template_domain.load_template_chain(catalog, "child", project_root="/workspace/project")
        == chain
    )
    with pytest.raises(ConfigError) as exc:
        template_domain.load_template_chain(catalog, "a")
    assert str(exc.value) == "template extends cycle: a -> b -> a"


def test_guest_models_properties_and_identities() -> None:
    info = _valid_guest()
    assert info.is_debian
    assert info.is_arm64
    assert not _valid_guest(arch="x86_64").is_arm64
    assert not _valid_guest(os_id="ubuntu").is_debian
    with pytest.raises(dataclasses.FrozenInstanceError):
        info.user = "root"  # type: ignore[misc]
    chain = template_domain.TemplateChain(name="base")
    assert chain.packages == []
    assert chain.checks == []
    assert chain.recipes == []
    assert chain.recommended_profiles == []
    assert chain.order == []
    plan = template_domain.BootstrapPlan(
        sandbox="demo", guest=info, packages=[], checks=[], recipes=[]
    )
    assert plan.commands == []
    bootstrap = template_domain.BootstrapResult(guest=info)
    assert bootstrap.checks == []
    command = template_domain.GuestCommandResult(("sbx",), 0, "out", "")
    assert command.argv == ("sbx",)
    with pytest.raises(dataclasses.FrozenInstanceError):
        command.returncode = 1  # type: ignore[misc]


def test_domain_template_and_presentation_exports() -> None:
    guest = _valid_guest()
    chain = template_domain.TemplateChain(
        name="base",
        packages=["pkg"],
        checks=[_check("check")],
        recipes=[_recipe("root", "echo", "recipe")],
    )
    plan = template_domain.build_bootstrap_plan("demo", guest, chain)
    assert isinstance(plan, template_domain.BootstrapPlan)
    assert plan.sandbox == "demo"
    assert plan.guest == guest
    assert plan.packages == ["pkg"]
    assert plan.commands[0] == template_domain.guest_argv(
        "demo", ["apt-get", "update"], user="root"
    )
    assert plan.commands[-1] == template_domain.guest_argv("demo", ["echo", "recipe"], user="root")
    assert plan.checks == [_check("check")]
    rendered = presentation.format_bootstrap_plan(plan)
    assert rendered.startswith("Guest bootstrap plan for demo:")
    assert "  Packages: pkg" in rendered
    assert "    [root] echo recipe" in rendered
    assert "    sbx exec --no-progress -u root demo -- echo recipe" in rendered
    outcome = template_domain.BootstrapResult(guest=guest)
    assert outcome.guest is guest
    assert outcome.checks == []
    command = template_domain.GuestCommandResult(("sbx",), 0, "out", "")
    assert (command.argv, command.returncode, command.stdout, command.stderr) == (
        ("sbx",),
        0,
        "out",
        "",
    )
    assert template_domain.guest_argv("demo", ["true"]) == [
        "sbx",
        "exec",
        "--no-progress",
        "demo",
        "--",
        "true",
    ]
    assert template_domain.validate_guest_platform(guest) is None
    assert opencode_domain.merge_json({"a": {"b": 1}}, {"a": {"c": 2}}) == {"a": {"b": 1, "c": 2}}
    assert isinstance(sbx_guest._PROBE_SCRIPT, str)
    assert "OS_ID=" in sbx_guest._PROBE_SCRIPT
    assert not (_ROOT / "guest.py").exists()
    assert not (_ROOT / "opencode.py").exists()


def test_guest_argv_and_platform_validation_exact_errors() -> None:
    assert template_domain.guest_argv("demo", ["true"], user="agent") == [
        "sbx",
        "exec",
        "--no-progress",
        "demo",
        "--",
        "true",
    ]
    assert template_domain.guest_argv("demo", ("echo", "hi"), user="root") == [
        "sbx",
        "exec",
        "--no-progress",
        "-u",
        "root",
        "demo",
        "--",
        "echo",
        "hi",
    ]
    with pytest.raises(ConfigError, match="unsupported guest user: nobody"):
        template_domain.guest_argv("demo", ["true"], user="nobody")
    for arch in ("aarch64", "arm64", "x86_64", "amd64"):
        template_domain.validate_guest_platform(_valid_guest(arch=arch))
    cases = [
        (
            _valid_guest(os_id="ubuntu", user="root", arch="sparc"),
            "guest OS is 'ubuntu'; this release supports the Debian-based sbx image only",
        ),
        (
            _valid_guest(user="root", arch="sparc"),
            "guest agent user is 'root', expected 'agent'",
        ),
        (
            _valid_guest(arch="sparc"),
            "unsupported guest architecture: 'sparc'",
        ),
    ]
    for invalid, expected in cases:
        with pytest.raises(SecurityBlock) as exc:
            template_domain.validate_guest_platform(invalid)
        assert str(exc.value) == expected


def test_build_bootstrap_plan_command_order_and_copies() -> None:
    chain = template_domain.TemplateChain(
        name="golang",
        packages=["pkg1", "pkg2"],
        checks=[_check("vim", "--version")],
        recipes=[
            _recipe("root", "apt-get", "install", "-y", "vim"),
            _recipe("agent", "go", "version"),
        ],
    )
    guest_info = _valid_guest()
    plan = template_domain.build_bootstrap_plan("demo", guest_info, chain)
    assert plan.sandbox == "demo"
    assert plan.guest is guest_info
    assert plan.commands == [
        ["sbx", "exec", "--no-progress", "-u", "root", "demo", "--", "apt-get", "update"],
        [
            "sbx",
            "exec",
            "--no-progress",
            "-u",
            "root",
            "demo",
            "--",
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            "pkg1",
            "pkg2",
        ],
        [
            "sbx",
            "exec",
            "--no-progress",
            "-u",
            "root",
            "demo",
            "--",
            "apt-get",
            "install",
            "-y",
            "vim",
        ],
        ["sbx", "exec", "--no-progress", "demo", "--", "go", "version"],
    ]
    assert plan.packages == chain.packages
    assert plan.packages is not chain.packages
    assert plan.checks == chain.checks
    assert plan.checks is not chain.checks
    assert plan.recipes == chain.recipes
    assert plan.recipes is not chain.recipes
    empty = template_domain.build_bootstrap_plan(
        "demo", guest_info, template_domain.TemplateChain(name="empty")
    )
    assert empty.commands == []


def test_bootstrap_service_plan_order_errors_and_no_confirmed_arg() -> None:
    chain = template_domain.TemplateChain(name="base", packages=["pkg"], checks=[_check("check")])
    valid_gateway = _FakeGateway(_valid_guest())
    service = GuestBootstrapService(valid_gateway)
    plan = service.plan_bootstrap("demo", chain)
    assert valid_gateway.events == [("probe", "demo")]
    assert plan == template_domain.build_bootstrap_plan("demo", _valid_guest(), chain)
    assert "confirmed" not in inspect.signature(service.plan_bootstrap).parameters
    assert "confirmed" not in inspect.signature(service.bootstrap_guest).parameters
    invalid_gateway = _FakeGateway(_valid_guest(os_id="ubuntu"))
    invalid_service = GuestBootstrapService(invalid_gateway)
    with pytest.raises(SecurityBlock, match="guest OS is 'ubuntu'"):
        invalid_service.plan_bootstrap("demo", chain)
    assert invalid_gateway.events == [("probe", "demo")]
    assert invalid_gateway.plans == []


def test_bootstrap_service_bootstrap_logs_order_and_failure(
    caplog: pytest.LogCaptureFixture,
) -> None:
    chain = template_domain.TemplateChain(name="base", packages=["pkg"], checks=[_check("check")])
    checks = [{"argv": "check", "output": "ok"}]
    gateway = _FakeGateway(_valid_guest(), checks=checks)
    service = GuestBootstrapService(gateway)
    caplog.set_level(logging.INFO, logger="sandboxspec.services.guest_bootstrap")
    outcome = service.bootstrap_guest("demo", chain)
    assert gateway.events == [("probe", "demo"), ("run_bootstrap", "demo")]
    assert outcome.guest == _valid_guest()
    assert outcome.checks == checks
    messages = [record.getMessage() for record in caplog.records]
    assert messages == [
        "bootstrapping guest: sandbox=demo packages=1 checks=1",
        "guest bootstrap completed: sandbox=demo checks=1",
    ]
    caplog.clear()
    failing = _FakeGateway(_valid_guest(), fail=True)
    with pytest.raises(RuntimeFailure, match="bootstrap failed"):
        GuestBootstrapService(failing).bootstrap_guest("demo", chain)
    assert failing.events == [("probe", "demo"), ("run_bootstrap", "demo")]
    assert [record.getMessage() for record in caplog.records] == [
        "bootstrapping guest: sandbox=demo packages=1 checks=1"
    ]


def test_format_bootstrap_plan_exact_text_and_redaction() -> None:
    chain = template_domain.TemplateChain(
        name="base",
        packages=["git", "curl"],
        checks=[_check("vim", "--version")],
        recipes=[_recipe("root", "apt-get", "install", "-y", "vim")],
    )
    plan = template_domain.build_bootstrap_plan("demo-api", _valid_guest(), chain)
    assert template_domain.build_bootstrap_plan("demo-api", _valid_guest(), chain) == plan
    expected = "\n".join(
        [
            "Guest bootstrap plan for demo-api:",
            "  OS: Debian GNU/Linux 13 (trixie) (debian 13, aarch64)",
            "  User: agent (1000), home /home/agent",
            "  Packages: git, curl",
            "  Checks:",
            "    vim --version",
            "  Reviewed guest recipes:",
            "    [root] apt-get install -y vim",
            "  Native commands:",
            "    sbx exec --no-progress -u root demo-api -- apt-get update",
            (
                "    sbx exec --no-progress -u root demo-api -- apt-get install -y "
                "--no-install-recommends git curl"
            ),
            ("    sbx exec --no-progress -u root demo-api -- apt-get install -y vim"),
        ]
    )
    assert presentation.format_bootstrap_plan(plan) == expected
    assert (
        presentation.format_bootstrap_plan(
            template_domain.build_bootstrap_plan("demo-api", _valid_guest(), chain)
        )
        == expected
    )
    plan.commands = [["sbx", "exec", "demo-api", "--", "echo", _SAMPLE_VALUE]]
    redacted = presentation.format_bootstrap_plan(plan)
    assert _SAMPLE_VALUE not in redacted
    assert "<redacted>" in redacted


def test_adapter_probe_parity_errors_and_protocol_runtime() -> None:
    captured: list[tuple[list[str], dict[str, object]]] = []

    def handler(argv: list[str], kwargs: dict[str, object]):
        captured.append((list(argv), dict(kwargs)))
        return result(argv, stdout=_PROBE_OUTPUT)

    gateway = SbxGuestGateway(FakeRunner(handler))
    assert isinstance(gateway, ports.GuestGateway)
    info = gateway.probe("demo-api")
    expected_argv = template_domain.guest_argv(
        "demo-api", ["/bin/sh", "-c", sbx_guest._PROBE_SCRIPT]
    )
    assert captured == [(expected_argv, {})]
    assert info == template_domain.GuestInfo(
        user="agent",
        uid="1000",
        home="/home/agent",
        cwd="/home/agent/workspace",
        arch="aarch64",
        os_id="debian",
        os_version="13",
        os_pretty="Debian GNU/Linux 13 (trixie)",
        tools={
            "python3": "/usr/bin/python3",
            "go": "",
            "docker": "/usr/bin/docker",
            "vim": "/usr/bin/vim",
            "git": "/usr/bin/git",
        },
    )
    bad_stdout = f"USER=agent\nTOKEN={_SAMPLE_VALUE}\n"
    bad_runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=bad_stdout))
    with pytest.raises(CapabilityError) as exc:
        SbxGuestGateway(bad_runner).probe("demo-api")
    assert str(exc.value) == f"could not probe guest demo-api: {redact_text(bad_stdout)}"
    assert _SAMPLE_VALUE not in str(exc.value)
    assert "<redacted>" in str(exc.value)


def test_adapter_run_argv_and_nonzero_result() -> None:
    captured: list[tuple[list[str], dict[str, object]]] = []

    def handler(argv: list[str], kwargs: dict[str, object]):
        captured.append((list(argv), dict(kwargs)))
        return result(argv, code=7, stdout="out\n", stderr="err\n")

    gateway = SbxGuestGateway(FakeRunner(handler))
    outcome = gateway.run("demo-api", ["echo", "hi"], user="root")
    expected_argv = [
        "sbx",
        "exec",
        "--no-progress",
        "-u",
        "root",
        "demo-api",
        "--",
        "echo",
        "hi",
    ]
    assert captured == [(expected_argv, {"check": False})]
    assert outcome == template_domain.GuestCommandResult(
        argv=tuple(expected_argv), returncode=7, stdout="out\n", stderr="err\n"
    )
    assert gateway.argv("demo-api", ("and", "agent")) == [
        "sbx",
        "exec",
        "--no-progress",
        "demo-api",
        "--",
        "and",
        "agent",
    ]
    with pytest.raises(ConfigError, match="unsupported guest user: nobody"):
        gateway.run("demo-api", ["true"], user="nobody")


def test_adapter_run_bootstrap_checks_redaction_order_and_failure() -> None:
    chain = template_domain.TemplateChain(
        name="base",
        packages=["pkg"],
        checks=[_check("long-check"), _check("secret-check")],
        recipes=[_recipe("root", "echo", "recipe")],
    )
    plan = template_domain.build_bootstrap_plan("demo-api", _valid_guest(), chain)
    captured: list[tuple[list[str], dict[str, object]]] = []

    def handler(argv: list[str], kwargs: dict[str, object]):
        captured.append((list(argv), dict(kwargs)))
        command = _guest_command(argv)
        if command == ["long-check"]:
            return result(argv, stdout="a" * 600)
        if command == ["secret-check"]:
            return result(argv, stderr=f"bad {_SAMPLE_VALUE}\n")
        return result(argv)

    outcome = SbxGuestGateway(FakeRunner(handler)).run_bootstrap("demo-api", plan)
    assert [call[0] for call in captured] == [
        *plan.commands,
        template_domain.guest_argv("demo-api", ["long-check"]),
        template_domain.guest_argv("demo-api", ["secret-check"]),
    ]
    assert all(kwargs == {} for _argv, kwargs in captured)
    assert outcome.guest is plan.guest
    assert outcome.checks == [
        {"argv": "long-check", "output": "a" * 500},
        {"argv": "secret-check", "output": redact_text(f"bad {_SAMPLE_VALUE}")},
    ]
    assert _SAMPLE_VALUE not in json.dumps(outcome.checks)

    def failing(argv: list[str], _kwargs: dict[str, object]):
        raise RuntimeFailure("command failed")

    with pytest.raises(RuntimeFailure, match="command failed"):
        SbxGuestGateway(FakeRunner(failing)).run_bootstrap("demo-api", plan)


def _deploy_runner(
    calls: list[tuple[list[str], dict[str, object]]],
    options: dict[str, object] | None = None,
) -> FakeRunner:
    values: dict[str, object] = {
        "existing_stdout": "",
        "existing_rc": 1,
        "copy_rc": 0,
        "copy_stderr": "",
        "readback_stdout": "{}",
        "readback_rc": 0,
        "chown_rc": 0,
    }
    values.update(options or {})
    cat_count = [0]

    def handler(argv: list[str], kwargs: dict[str, object]):
        calls.append((list(argv), dict(kwargs)))
        command = _guest_command(argv)
        if command == ["cat", _GUEST_PATH]:
            cat_count[0] += 1
            prefix = "existing" if cat_count[0] == 1 else "readback"
            return result(
                argv,
                code=int(values[f"{prefix}_rc"]),  # type: ignore[arg-type]
                stdout=str(values[f"{prefix}_stdout"]),
            )
        if argv[:2] == ["sbx", "cp"]:
            return result(
                argv,
                code=int(values["copy_rc"]),  # type: ignore[arg-type]
                stderr=str(values["copy_stderr"]),
            )
        if command and command[0] in {"chown", "chmod"}:
            return result(argv, code=int(values["chown_rc"]))  # type: ignore[arg-type]
        return result(argv)

    return FakeRunner(handler)


def test_adapter_deploy_config_without_existing_config(tmp_path: Path) -> None:
    composed = tmp_path / "opencode.json"
    composed.write_text('{"model": "local/llama"}', encoding="utf-8")
    calls: list[tuple[list[str], dict[str, object]]] = []
    runner = _deploy_runner(calls, {"readback_stdout": '{"deployed": true}'})
    assert "confirmed" not in inspect.signature(SbxGuestGateway.deploy_opencode_config).parameters
    outcome = SbxGuestGateway(runner).deploy_opencode_config("demo-api", composed)
    assert [argv for argv, _kwargs in calls] == [
        [
            "sbx",
            "exec",
            "--no-progress",
            "demo-api",
            "--",
            "mkdir",
            "-p",
            "/home/agent/.config/opencode",
        ],
        [
            "sbx",
            "exec",
            "--no-progress",
            "demo-api",
            "--",
            "cp",
            "-p",
            _GUEST_PATH,
            _BACKUP_PATH,
        ],
        ["sbx", "exec", "--no-progress", "demo-api", "--", "cat", _GUEST_PATH],
        ["sbx", "cp", str(composed), f"demo-api:{_GUEST_PATH}"],
        [
            "sbx",
            "exec",
            "--no-progress",
            "-u",
            "root",
            "demo-api",
            "--",
            "chown",
            "agent:agent",
            _GUEST_PATH,
        ],
        [
            "sbx",
            "exec",
            "--no-progress",
            "-u",
            "root",
            "demo-api",
            "--",
            "chmod",
            "600",
            _GUEST_PATH,
        ],
        ["sbx", "exec", "--no-progress", "demo-api", "--", "cat", _GUEST_PATH],
    ]
    assert calls[3][1] == {}
    assert all(kwargs == {"check": False} for idx, (_argv, kwargs) in enumerate(calls) if idx != 3)
    assert outcome.stdout == '{"deployed": true}'
    assert not (tmp_path / "opencode-merged.json").exists()


def test_adapter_deploy_config_merges_existing_and_preserves_native_keys(
    tmp_path: Path,
) -> None:
    composed = tmp_path / "opencode.json"
    desired = {
        "model": "local/llama",
        "providers": {
            "local": {
                "settings": {"baseURL": "http://new"},
                "models": {"m": {"name": "M"}},
            }
        },
        "list": [3],
    }
    composed.write_text(json.dumps(desired), encoding="utf-8")
    existing = {
        "model": "old",
        "providers": {"local": {"settings": {"baseURL": "http://old", "extra": True}}},
        "mcp": {"native": {"type": "remote"}},
        "list": [1, 2],
    }
    calls: list[tuple[list[str], dict[str, object]]] = []
    runner = _deploy_runner(calls, {"existing_stdout": json.dumps(existing), "existing_rc": 0})
    SbxGuestGateway(runner).deploy_opencode_config("demo-api", composed)
    merged_path = tmp_path / "opencode-merged.json"
    expected = {
        "model": "local/llama",
        "providers": {
            "local": {
                "settings": {"baseURL": "http://new", "extra": True},
                "models": {"m": {"name": "M"}},
            }
        },
        "mcp": {"native": {"type": "remote"}},
        "list": [3],
    }
    assert json.loads(merged_path.read_text(encoding="utf-8")) == expected
    assert merged_path.read_text(encoding="utf-8") == (
        json.dumps(expected, indent=2, sort_keys=True) + "\n"
    )
    assert merged_path.stat().st_mode & 0o777 == 0o600
    assert calls[3][0] == ["sbx", "cp", str(merged_path), f"demo-api:{_GUEST_PATH}"]
    assert json.loads(composed.read_text(encoding="utf-8")) == desired


def test_adapter_deploy_config_token_scan_and_private_key_parity(
    tmp_path: Path,
) -> None:
    composed = tmp_path / "opencode.json"
    composed.write_text('{"model": "local/llama"}', encoding="utf-8")
    token_calls: list[tuple[list[str], dict[str, object]]] = []
    runner = _deploy_runner(
        token_calls,
        {"existing_stdout": json.dumps({"apiKey": _SAMPLE_VALUE}), "existing_rc": 0},
    )
    with pytest.raises(SecurityBlock) as exc:
        SbxGuestGateway(runner).deploy_opencode_config("demo-api", composed)
    assert str(exc.value) == (
        f"credential-shaped value in native OpenCode config: demo-api:{_GUEST_PATH}"
    )
    assert not any(argv[:2] == ["sbx", "cp"] for argv, _kwargs in token_calls)
    private_key = "-----BEGIN PRIVATE KEY-----"
    private_calls: list[tuple[list[str], dict[str, object]]] = []
    key_runner = _deploy_runner(
        private_calls,
        {"existing_stdout": json.dumps({"note": private_key}), "existing_rc": 0},
    )
    outcome = SbxGuestGateway(key_runner).deploy_opencode_config("demo-api", composed)
    assert outcome.stdout == "{}"
    assert any(argv[:2] == ["sbx", "cp"] for argv, _kwargs in private_calls)
    merged = (tmp_path / "opencode-merged.json").read_text(encoding="utf-8")
    assert private_key in merged


@pytest.mark.parametrize(
    ("existing_stdout", "message"),
    [
        (
            "not-json",
            "existing guest OpenCode config is not valid JSON; refusing to overwrite it",
        ),
        ("[]", "existing guest OpenCode config is not a JSON object"),
    ],
)
def test_adapter_deploy_config_rejects_invalid_existing_json(
    tmp_path: Path, existing_stdout: str, message: str
) -> None:
    composed = tmp_path / "opencode.json"
    composed.write_text('{"model": "local/llama"}', encoding="utf-8")
    calls: list[tuple[list[str], dict[str, object]]] = []
    runner = _deploy_runner(calls, {"existing_stdout": existing_stdout, "existing_rc": 0})
    with pytest.raises(SecurityBlock) as exc:
        SbxGuestGateway(runner).deploy_opencode_config("demo-api", composed)
    assert str(exc.value) == message
    if existing_stdout == "not-json":
        assert isinstance(exc.value.__cause__, json.JSONDecodeError)
    assert not any(argv[:2] == ["sbx", "cp"] for argv, _kwargs in calls)


def test_adapter_deploy_config_copy_and_readback_conflicts(tmp_path: Path) -> None:
    composed = tmp_path / "opencode.json"
    composed.write_text('{"model": "local/llama"}', encoding="utf-8")
    copy_calls: list[tuple[list[str], dict[str, object]]] = []
    copy_runner = _deploy_runner(
        copy_calls,
        {"copy_rc": 1, "copy_stderr": f"denied {_SAMPLE_VALUE}"},
    )
    with pytest.raises(ConflictError) as exc:
        SbxGuestGateway(copy_runner).deploy_opencode_config("demo-api", composed)
    assert str(exc.value) == (f"native file copy failed: {redact_text(f'denied {_SAMPLE_VALUE}')}")
    assert len(copy_calls) == 4
    readback_calls: list[tuple[list[str], dict[str, object]]] = []
    readback_runner = _deploy_runner(
        readback_calls,
        {"chown_rc": 1, "readback_rc": 1},
    )
    with pytest.raises(ConflictError, match="could not read back deployed OpenCode config"):
        SbxGuestGateway(readback_runner).deploy_opencode_config("demo-api", composed)
    assert any(_guest_command(argv)[:1] == ["chown"] for argv, _kwargs in readback_calls)
    assert any(_guest_command(argv)[:1] == ["chmod"] for argv, _kwargs in readback_calls)


def test_adapter_read_opencode_config_and_list_sessions() -> None:
    captured: list[tuple[list[str], dict[str, object]]] = []

    def handler(argv: list[str], kwargs: dict[str, object]):
        captured.append((list(argv), dict(kwargs)))
        if "list" in argv:
            return result(
                argv,
                stdout=json.dumps(
                    [
                        {"id": "s1"},
                        {"sessionID": "s2"},
                        {"session_id": "s3"},
                        {"id": "s1"},
                        {},
                        "ignored",
                        {"id": 123},
                    ]
                ),
            )
        return result(argv, stdout='{"ok": true}')

    gateway = SbxGuestGateway(FakeRunner(handler))
    read = gateway.read_opencode_config("demo-api")
    assert captured[0] == (
        ["sbx", "exec", "--no-progress", "demo-api", "--", "cat", _GUEST_PATH],
        {"check": False},
    )
    assert read.stdout == '{"ok": true}'
    sessions = gateway.list_sessions("demo-api", "/home/agent/workspace/demo-api")
    assert sessions == ["s1", "s2", "s3", "s1"]
    assert captured[1] == (
        [
            "sbx",
            "exec",
            "--no-progress",
            "-w",
            "/home/agent/workspace/demo-api",
            "demo-api",
            "--",
            "opencode",
            "session",
            "list",
            "--format",
            "json",
        ],
        {},
    )


@pytest.mark.parametrize(
    ("stdout", "message"),
    [
        ("not-json", "could not parse OpenCode session list JSON"),
        ("{}", "unexpected OpenCode session list payload"),
    ],
)
def test_adapter_list_sessions_errors(stdout: str, message: str) -> None:
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=stdout))
    with pytest.raises(CapabilityError) as exc:
        SbxGuestGateway(runner).list_sessions("demo-api", "/workspace")
    assert str(exc.value) == message
    if stdout == "not-json":
        assert isinstance(exc.value.__cause__, json.JSONDecodeError)


def test_adapter_export_sessions_order_modes_and_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    target = tmp_path / "sessions"
    captured: list[tuple[list[str], dict[str, object]]] = []

    def handler(argv: list[str], kwargs: dict[str, object]):
        captured.append((list(argv), dict(kwargs)))
        if "list" in argv:
            return result(argv, stdout=json.dumps([{"id": "s1"}, {"id": "s2"}]))
        return result(argv, stdout=json.dumps({"session": argv[-1]}))

    caplog.set_level(logging.INFO, logger="sandboxspec.adapters.sbx_guest")
    exported = SbxGuestGateway(FakeRunner(handler)).export_sessions(
        "demo-api", "/workspace/demo-api", target
    )
    assert exported == ["s1", "s2"]
    assert captured[0][0][-4:] == ["session", "list", "--format", "json"]
    assert captured[1][0] == [
        "sbx",
        "exec",
        "--no-progress",
        "-w",
        "/workspace/demo-api",
        "demo-api",
        "--",
        "opencode",
        "session",
        "export",
        "s1",
    ]
    assert captured[2][0][-3:] == ["session", "export", "s2"]
    assert all(kwargs == {} for _argv, kwargs in captured)
    for session_id in ("s1", "s2"):
        path = target / f"session-{session_id}.json"
        assert json.loads(path.read_text(encoding="utf-8")) == {"session": session_id}
        assert path.stat().st_mode & 0o777 == 0o600
    assert target.stat().st_mode & 0o777 == 0o700
    assert any(
        record.getMessage() == "exported OpenCode sessions: sandbox=demo-api count=2"
        for record in caplog.records
    )


def test_adapter_export_sessions_preserves_unvalidated_session_id(
    tmp_path: Path,
) -> None:
    target = tmp_path / "sessions"

    def handler(argv: list[str], _kwargs: dict[str, object]):
        if "list" in argv:
            return result(argv, stdout=json.dumps([{"id": "../escape"}]))
        return result(argv, stdout="{}")

    gateway = SbxGuestGateway(FakeRunner(handler))
    # session IDs are used directly in the output filename.
    with pytest.raises(FileNotFoundError):
        gateway.export_sessions("demo-api", "/workspace/demo-api", target)


def test_adapter_import_sessions_order_ignored_failures_and_copy_error(
    tmp_path: Path,
) -> None:
    session_dir = tmp_path / "sessions"
    session_dir.mkdir()
    for name in ("session-b.json", "session-a.json", "ignored.txt"):
        (session_dir / name).write_text("{}", encoding="utf-8")
    captured: list[tuple[list[str], dict[str, object]]] = []

    def handler(argv: list[str], kwargs: dict[str, object]):
        captured.append((list(argv), dict(kwargs)))
        if argv[:2] == ["sbx", "cp"]:
            return result(argv)
        return result(argv, code=1, stderr="ignored failure")

    SbxGuestGateway(FakeRunner(handler)).import_sessions("demo-api", session_dir)
    copy_a = [
        "sbx",
        "cp",
        str(session_dir / "session-a.json"),
        f"demo-api:{_guest_tmp('session-a.json')}",
    ]
    copy_b = [
        "sbx",
        "cp",
        str(session_dir / "session-b.json"),
        f"demo-api:{_guest_tmp('session-b.json')}",
    ]
    import_a = template_domain.guest_argv(
        "demo-api", ["opencode", "session", "import", _guest_tmp("session-a.json")]
    )
    rm_a = template_domain.guest_argv("demo-api", ["rm", "-f", _guest_tmp("session-a.json")])
    import_b = template_domain.guest_argv(
        "demo-api", ["opencode", "session", "import", _guest_tmp("session-b.json")]
    )
    rm_b = template_domain.guest_argv("demo-api", ["rm", "-f", _guest_tmp("session-b.json")])
    assert [argv for argv, _kwargs in captured] == [
        copy_a,
        import_a,
        rm_a,
        copy_b,
        import_b,
        rm_b,
    ]
    assert all(kwargs == {"check": False} for _argv, kwargs in captured)
    failing_calls: list[list[str]] = []

    def failing(argv: list[str], _kwargs: dict[str, object]):
        failing_calls.append(list(argv))
        return result(argv, code=1, stderr="copy denied")

    with pytest.raises(ConflictError) as exc:
        SbxGuestGateway(FakeRunner(failing)).import_sessions("demo-api", session_dir)
    assert str(exc.value) == "native session transfer failed: session-a.json"
    assert len(failing_calls) == 1


def test_adapter_archive_workspace_argv_excludes_and_error() -> None:
    captured: list[tuple[list[str], dict[str, object]]] = []

    def handler(argv: list[str], kwargs: dict[str, object]):
        captured.append((list(argv), dict(kwargs)))
        return result(argv)

    SbxGuestGateway(FakeRunner(handler)).archive_workspace(
        "demo-api", "/workspace", _guest_tmp("a.tar.gz"), (".env", "*.key")
    )
    assert captured == [
        (
            [
                "sbx",
                "exec",
                "--no-progress",
                "demo-api",
                "--",
                "tar",
                "-czf",
                _guest_tmp("a.tar.gz"),
                "-C",
                "/workspace",
                "--exclude=.env",
                "--exclude=*.key",
                ".",
            ],
            {"check": False},
        )
    ]
    bad_runner = FakeRunner(
        lambda argv, _kwargs: result(argv, code=1, stderr=f"tar {_SAMPLE_VALUE}")
    )
    with pytest.raises(BackupError) as exc:
        SbxGuestGateway(bad_runner).archive_workspace(
            "demo-api", "/workspace", _guest_tmp("a.tar.gz"), (".env",)
        )
    assert str(exc.value) == (f"guest tar failed: {redact_text(f'tar {_SAMPLE_VALUE}')}")


def test_adapter_extract_archive_order_ignored_failures_and_transfer_error(
    tmp_path: Path,
) -> None:
    archive = tmp_path / "backup.tar.gz"
    archive.write_bytes(b"archive")
    captured: list[tuple[list[str], dict[str, object]]] = []

    def handler(argv: list[str], kwargs: dict[str, object]):
        captured.append((list(argv), dict(kwargs)))
        if argv[:2] == ["sbx", "cp"]:
            return result(argv)
        return result(argv, code=1, stderr="ignored failure")

    SbxGuestGateway(FakeRunner(handler)).extract_archive(
        "demo-api", "/workspace", archive, _guest_tmp("restore.tar.gz")
    )
    assert [argv for argv, _kwargs in captured] == [
        template_domain.guest_argv("demo-api", ["mkdir", "-p", "/workspace"]),
        ["sbx", "cp", str(archive), "demo-api:/tmp/restore.tar.gz"],
        template_domain.guest_argv(
            "demo-api", ["tar", "-xzf", _guest_tmp("restore.tar.gz"), "-C", "/workspace"]
        ),
        template_domain.guest_argv("demo-api", ["rm", "-f", _guest_tmp("restore.tar.gz")]),
    ]
    assert all(kwargs == {"check": False} for _argv, kwargs in captured)
    failing_calls: list[list[str]] = []

    def failing(argv: list[str], _kwargs: dict[str, object]):
        failing_calls.append(list(argv))
        return result(argv, code=1, stderr="transfer failed")

    with pytest.raises(ConflictError, match="native archive transfer failed"):
        SbxGuestGateway(FakeRunner(failing)).extract_archive(
            "demo-api", "/workspace", archive, _guest_tmp("restore.tar.gz")
        )
    assert len(failing_calls) == 2


def test_adapter_git_state_exact_argv_order_and_flags() -> None:
    captured: list[tuple[list[str], dict[str, object]]] = []

    def handler(argv: list[str], kwargs: dict[str, object]):
        captured.append((list(argv), dict(kwargs)))
        if "--abbrev-ref" in argv:
            return result(argv, stdout="main\n")
        if "rev-parse" in argv:
            return result(argv, code=1, stderr="no head")
        return result(argv, stdout=" M file.txt\n\n")

    state = SbxGuestGateway(FakeRunner(handler)).git_state("demo-api", "/workspace")
    assert state == {"branch": "main", "head": None, "dirty": True}
    prefix = ["sbx", "exec", "--no-progress", "-w", "/workspace", "demo-api", "--", "git"]
    assert [argv for argv, _kwargs in captured] == [
        [*prefix, "rev-parse", "--abbrev-ref", "HEAD"],
        [*prefix, "rev-parse", "HEAD"],
        [*prefix, "status", "--porcelain"],
    ]
    assert all(kwargs == {"check": False} for _argv, kwargs in captured)


def test_adapter_configure_opencode_service_and_diagnose_vim() -> None:
    service_calls: list[tuple[list[str], dict[str, object]]] = []

    def service_handler(argv: list[str], kwargs: dict[str, object]):
        service_calls.append((list(argv), dict(kwargs)))
        command = _guest_command(argv)
        if command == ["opencode", "service", "status"]:
            return result(argv, stdout="running\n")
        return result(argv, code=1, stderr="ignored failure")

    status = SbxGuestGateway(FakeRunner(service_handler)).configure_opencode_service(
        "demo-api", "4096"
    )
    commands = [
        ["opencode", "service", "set", "hostname", "127.0.0.1"],
        ["opencode", "service", "set", "port", "4096"],
        ["opencode", "service", "set", "remote", "false"],
        ["opencode", "service", "start"],
        ["opencode", "service", "status"],
    ]
    assert [argv for argv, _kwargs in service_calls] == [
        template_domain.guest_argv("demo-api", command) for command in commands
    ]
    assert all(kwargs == {"check": False} for _argv, kwargs in service_calls)
    assert status.stdout == "running\n"
    vim_calls: list[list[str]] = []

    def vim_handler(argv: list[str], _kwargs: dict[str, object]):
        vim_calls.append(list(argv))
        script = argv[-1]
        if "command -v vim" in script:
            return result(argv, stdout=" /usr/bin/vim \n")
        if "update-alternatives" in script:
            return result(argv, stderr=f"alt {_SAMPLE_VALUE}")
        return result(argv, stdout="")

    report = SbxGuestGateway(FakeRunner(vim_handler)).diagnose_vim("demo-api")
    expected_scripts = [
        "command -v vim || true",
        "dpkg -L vim 2>/dev/null | head -40 || true",
        "ls -l /usr/bin/vim.basic /usr/bin/vim /etc/alternatives/vim 2>/dev/null || true",
        "update-alternatives --display vim 2>/dev/null || true",
        "printf '%s\\n' \"$PATH\"",
    ]
    assert vim_calls == [
        template_domain.guest_argv("demo-api", ["/bin/sh", "-c", script])
        for script in expected_scripts
    ]
    assert list(report) == [
        "command",
        "dpkg",
        "binaries",
        "alternatives",
        "path",
    ]
    assert report["command"] == "/usr/bin/vim"
    assert report["alternatives"] == redact_text(f"alt {_SAMPLE_VALUE}")
    assert _SAMPLE_VALUE not in report["alternatives"]


def test_service_and_adapter_signatures() -> None:
    assert list(inspect.signature(SbxGuestGateway.probe).parameters) == ["self", "sandbox"]
    assert list(inspect.signature(GuestBootstrapService.plan_bootstrap).parameters) == [
        "self",
        "sandbox",
        "template",
    ]
    assert list(inspect.signature(SbxGuestGateway.diagnose_vim).parameters) == [
        "self",
        "sandbox",
    ]
    run_sig = inspect.signature(SbxGuestGateway.run)
    assert list(run_sig.parameters) == ["self", "sandbox", "argv", "user"]
    assert run_sig.parameters["user"].kind is inspect.Parameter.KEYWORD_ONLY
    resolve_sig = inspect.signature(template_domain.load_template_chain)
    assert list(resolve_sig.parameters) == ["catalog", "name", "project_root", "stack"]
    assert resolve_sig.parameters["project_root"].default is None
    bootstrap_sig = inspect.signature(GuestBootstrapService.bootstrap_guest)
    assert list(bootstrap_sig.parameters) == ["self", "sandbox", "template"]
    assert "confirmed" not in bootstrap_sig.parameters


def test_bootstrap_service_validation_failure_after_logging_and_probe(
    caplog: pytest.LogCaptureFixture,
) -> None:
    template = template_domain.TemplateChain(name="base")
    gateway = _FakeGateway(_valid_guest(os_id="ubuntu"))
    caplog.set_level(logging.INFO, logger="sandboxspec.services.guest_bootstrap")
    with pytest.raises(SecurityBlock) as exc:
        GuestBootstrapService(gateway).bootstrap_guest("demo-api", template)
    assert str(exc.value) == (
        "guest OS is 'ubuntu'; this release supports the Debian-based sbx image only"
    )
    assert gateway.events == [("probe", "demo-api")]
    assert gateway.plans == []
    assert [record.getMessage() for record in caplog.records] == [
        "bootstrapping guest: sandbox=demo-api packages=0 checks=0"
    ]
    signature = inspect.signature(GuestBootstrapService.bootstrap_guest)
    assert "confirmed" not in signature.parameters


def test_service_and_adapter_delegate_through_gateway() -> None:
    template = template_domain.TemplateChain(name="base", checks=[_check("check")])
    captured: list[list[str]] = []

    def handler(argv: list[str], _kwargs: dict[str, object]):
        captured.append(list(argv))
        command = _guest_command(argv)
        if len(command) >= 3 and command[:2] == ["/bin/sh", "-c"]:
            return result(argv, stdout=_PROBE_OUTPUT)
        if command == ["check"]:
            return result(argv, stdout="ok")
        return result(argv)

    runner = FakeRunner(handler)
    service = GuestBootstrapService(SbxGuestGateway(runner))
    plan = service.plan_bootstrap("demo-api", template)
    assert isinstance(plan, template_domain.BootstrapPlan)
    assert plan.guest == _valid_guest()
    assert list(captured) == [
        template_domain.guest_argv("demo-api", ["/bin/sh", "-c", sbx_guest._PROBE_SCRIPT])
    ]
    captured.clear()
    outcome = GuestBootstrapService(SbxGuestGateway(runner)).bootstrap_guest("demo-api", template)
    assert isinstance(outcome, template_domain.BootstrapResult)
    assert outcome.checks == [{"argv": "check", "output": "ok"}]
    assert captured == [
        template_domain.guest_argv("demo-api", ["/bin/sh", "-c", sbx_guest._PROBE_SCRIPT]),
        template_domain.guest_argv("demo-api", ["check"]),
    ]
    command = SbxGuestGateway(runner).run("demo-api", ["echo", "hi"])
    assert isinstance(command, template_domain.GuestCommandResult)
    assert command.argv == tuple(template_domain.guest_argv("demo-api", ["echo", "hi"]))
    assert SbxGuestGateway(runner).probe("demo-api") == _valid_guest()
