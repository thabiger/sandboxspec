from __future__ import annotations

from pathlib import Path

import pytest

from sandboxspec import guest
from sandboxspec.errors import SecurityBlock
from tests.fake_runner import FakeRunner, result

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
    python = guest.resolve_template(repo_root, "python")
    assert python.order == ["base", "python"]
    assert "python3" in python.packages
    base = guest.resolve_template(repo_root, "base")
    assert any("update-alternatives" in " ".join(recipe["argv"]) for recipe in base.recipes)
    golang = guest.resolve_template(repo_root, "golang")
    assert golang.order == ["base", "golang"]
    assert "golang-go" in golang.packages
    assert any("delve" in " ".join(recipe["argv"]) for recipe in golang.recipes)


def test_probe_and_validate_debian_agent() -> None:
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=PROBE))
    info = guest.probe_guest(runner, "demo-api")
    assert info.user == "agent"
    assert info.is_debian
    assert info.is_arm64
    guest.validate_guest_platform(info)
    assert info.tools["docker"] == "/usr/bin/docker"


def test_validate_guest_rejects_wrong_os_and_user() -> None:
    info = guest.GuestInfo(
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
        guest.validate_guest_platform(info)


def test_bootstrap_plan_includes_apt_and_recipes(repo_root: Path) -> None:
    template = guest.resolve_template(repo_root, "golang")
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=PROBE))
    plan = guest.plan_bootstrap(runner, "demo-api", template)
    assert plan.packages
    rendered = guest.format_bootstrap_plan(plan)
    assert "apt-get install" in rendered
    assert "delve" in rendered
    assert all(command[0] == "sbx" for command in plan.commands)


def test_bootstrap_requires_confirmation(repo_root: Path) -> None:
    template = guest.resolve_template(repo_root, "base")
    with pytest.raises(SecurityBlock):
        guest.bootstrap_guest(FakeRunner(), "demo-api", template, confirmed=False)


def test_diagnose_vim_is_read_only_report() -> None:
    def handler(argv: list[str], _kwargs: dict):
        if "command -v vim" in argv[-1]:
            return result(argv, stdout="/usr/bin/vim")
        if "update-alternatives" in argv[-1]:
            return result(argv, stdout="/usr/bin/vim.basic")
        return result(argv, stdout="")

    report = guest.diagnose_vim(FakeRunner(handler), "demo-api")
    assert report["command"] == "/usr/bin/vim"
    assert "alternatives" in report
