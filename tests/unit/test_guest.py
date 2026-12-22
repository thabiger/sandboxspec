from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

from sandboxspec.adapters import sbx_guest
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.domain import templates as guest_domain
from sandboxspec.domain.errors import Cancelled, SecurityBlock
from sandboxspec.entrypoints import presentation
from sandboxspec.services.guest_bootstrap import GuestBootstrapService
from tests.fake_runner import FakeRunner, result
from tests.support import resolve_template

PROBE = """USER=agent
UID=1000
HOME=/home/agent
PWD=/home/agent/workspace
ARCH=aarch64
OS_ID=debian
OS_VERSION=13
OS_PRETTY=Docker Hardened Images/Debian GNU/Linux 13 (trixie)
PYTHON=/usr/bin/python3
GO=
DOCKER=/usr/bin/docker
VIM=/usr/bin/vim
GIT=/usr/bin/git
"""


def test_resolve_python_and_golang_templates(repo_root: Path) -> None:
    python = resolve_template(repo_root, "python")
    assert python.order == ["base", "python"]
    assert "python3" in python.packages
    base = resolve_template(repo_root, "base")
    assert any("update-alternatives" in " ".join(recipe.argv) for recipe in base.recipes)
    golang = resolve_template(repo_root, "golang")
    assert golang.order == ["base", "golang"]
    assert "golang-go" in golang.packages
    assert any("delve" in " ".join(recipe.argv) for recipe in golang.recipes)


def test_probe_and_validate_debian_agent() -> None:
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=PROBE))
    info = SbxGuestGateway(runner).probe("demo-api")
    assert info.user == "agent"
    assert info.is_debian
    assert info.is_arm64
    guest_domain.validate_guest_platform(info)
    assert info.tools["docker"] == "/usr/bin/docker"


def test_validate_guest_rejects_wrong_os_and_user() -> None:
    info = guest_domain.GuestInfo(
        user="root",
        uid="0",
        home="/root",
        cwd="/",
        arch="x86_64",
        os_id="ubuntu",
        os_version="24.04",
        os_pretty="Ubuntu",
        tools={},
    )
    with pytest.raises(SecurityBlock):
        guest_domain.validate_guest_platform(info)


def test_bootstrap_plan_includes_apt_and_recipes(repo_root: Path) -> None:
    template = resolve_template(repo_root, "golang")
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=PROBE))
    plan = GuestBootstrapService(SbxGuestGateway(runner)).plan_bootstrap("demo-api", template)
    assert plan.packages
    rendered = presentation.format_bootstrap_plan(plan)
    assert "apt-get install" in rendered
    assert "delve" in rendered
    assert all(command[0] == "sbx" for command in plan.commands)


def test_bootstrap_requires_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    digest = "a" * 64
    with pytest.raises(Cancelled) as missing:
        presentation.require_confirmation(
            digest=digest,
            provided_hash=None,
            prompt="Apply this guest bootstrap plan?",
            typed_value="demo-api",
        )
    assert str(missing.value) == (
        "interactive confirmation is unavailable; rerun with the exact --confirm-hash"
    )
    with pytest.raises(Cancelled) as mismatch:
        presentation.require_confirmation(
            digest=digest,
            provided_hash="b" * 64,
            prompt="Apply this guest bootstrap plan?",
            typed_value="demo-api",
        )
    assert str(mismatch.value) == "confirmation hash does not match the current reviewed plan"


def test_bootstrap_guest_runs_gateway_commands(repo_root: Path) -> None:
    template = resolve_template(repo_root, "python")

    def handler(argv: list[str], _kwargs: dict):
        if argv[-2:] == ["-c", sbx_guest._PROBE_SCRIPT]:
            return result(argv, stdout=PROBE)
        return result(argv, stdout="ok")

    runner = FakeRunner(handler)
    service = GuestBootstrapService(SbxGuestGateway(runner))
    plan = service.plan_bootstrap("demo-api", template)
    runner.calls.clear()
    outcome = service.bootstrap_guest("demo-api", template)

    assert outcome.guest == plan.guest
    assert outcome.checks == [
        {"argv": " ".join(check.argv), "output": "ok"} for check in plan.checks
    ]
    assert runner.calls == [
        guest_domain.guest_argv("demo-api", ["/bin/sh", "-c", sbx_guest._PROBE_SCRIPT]),
        *plan.commands,
        *(guest_domain.guest_argv("demo-api", check.argv) for check in plan.checks),
    ]


def test_diagnose_vim_is_read_only_report() -> None:
    def handler(argv: list[str], _kwargs: dict):
        if "command -v vim" in argv[-1]:
            return result(argv, stdout="/usr/bin/vim")
        if "update-alternatives" in argv[-1]:
            return result(argv, stdout="/usr/bin/vim.basic")
        return result(argv, stdout="")

    report = SbxGuestGateway(FakeRunner(handler)).diagnose_vim("demo-api")
    assert report["command"] == "/usr/bin/vim"
    assert "alternatives" in report
