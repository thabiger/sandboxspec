"""Generic guest templates, Debian/ARM64 discovery and idempotent bootstrap."""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from sandboxspec import config
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.adapters.native_runner import Runner, display_argv
from sandboxspec.domain.catalog import (
    TemplateCheckSpec,
    TemplateRecipeSpec,
)
from sandboxspec.domain.errors import CapabilityError, ConfigError, SecurityBlock
from sandboxspec.domain.secrets import redact_text

logger = logging.getLogger(__name__)

_PROBE_SCRIPT = r"""
set -eu
echo "USER=$(id -un)"
echo "UID=$(id -u)"
echo "HOME=$HOME"
echo "PWD=$(pwd)"
echo "ARCH=$(uname -m)"
echo "OS_ID=$(. /etc/os-release && printf '%s' "${ID:-}")"
echo "OS_VERSION=$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")"
echo "OS_PRETTY=$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-}")"
echo "PYTHON=$(command -v python3 || true)"
echo "GO=$(command -v go || true)"
echo "DOCKER=$(command -v docker || true)"
echo "VIM=$(command -v vim || true)"
echo "GIT=$(command -v git || true)"
"""


@dataclass(frozen=True)
class GuestInfo:
    """Observed guest OS, user, workspace and tool information."""

    user: str
    uid: str
    home: str
    cwd: str
    arch: str
    os_id: str
    os_version: str
    os_pretty: str
    tools: Mapping[str, str]

    @property
    def is_debian(self) -> bool:
        """Return whether the guest reports Debian."""
        return self.os_id == "debian"

    @property
    def is_arm64(self) -> bool:
        """Return whether the guest reports an ARM64 architecture."""
        return self.arch in {"aarch64", "arm64"}


@dataclass
class TemplateChain:
    """Resolved package, check and recipe chain for a guest template."""

    name: str
    packages: list[str] = field(default_factory=list)
    checks: list[TemplateCheckSpec] = field(default_factory=list)
    recipes: list[TemplateRecipeSpec] = field(default_factory=list)
    recommended_profiles: list[str] = field(default_factory=list)
    order: list[str] = field(default_factory=list)


def _load_chain(
    repository: CatalogRepository,
    name: str,
    project_root: Path | None = None,
    stack: tuple[str, ...] = (),
) -> TemplateChain:
    if name in stack:
        raise ConfigError(f"template extends cycle: {' -> '.join([*stack, name])}")
    template = repository.template(name, project_root=project_root)
    chain = TemplateChain(name=name)
    for parent in template.extends:
        parent_chain = _load_chain(repository, parent, project_root, (*stack, name))
        chain.order.extend(parent_chain.order)
        chain.packages.extend(parent_chain.packages)
        chain.checks.extend(parent_chain.checks)
        chain.recipes.extend(parent_chain.recipes)
        chain.recommended_profiles.extend(parent_chain.recommended_profiles)
    chain.order.append(name)
    chain.packages.extend(template.packages.apt)
    chain.checks.extend(template.checks)
    chain.recipes.extend(template.recipes)
    chain.recommended_profiles.extend(template.recommended_profiles)
    # Deterministic de-duplication.
    chain.packages = list(dict.fromkeys(chain.packages))
    seen_checks: set[tuple[str, ...]] = set()
    checks: list[TemplateCheckSpec] = []
    for check in chain.checks:
        key = check.argv
        if key not in seen_checks:
            seen_checks.add(key)
            checks.append(check)
    chain.checks = checks
    seen_recipes: set[tuple[str, ...]] = set()
    recipes: list[TemplateRecipeSpec] = []
    for recipe in chain.recipes:
        key = recipe.argv
        if key not in seen_recipes:
            seen_recipes.add(key)
            recipes.append(recipe)
    chain.recipes = recipes
    chain.recommended_profiles = list(dict.fromkeys(chain.recommended_profiles))
    return chain


def resolve_template(
    repo_root: str | Path,
    name: str,
    *,
    project_root: str | Path | None = None,
) -> TemplateChain:
    """Resolve a template and its extends chain deterministically."""
    root = Path(repo_root)
    repository = CatalogRepository(root, settings=config.current_settings())
    return _load_chain(
        repository,
        name,
        None if project_root is None else Path(project_root),
    )


def guest_argv(sandbox: str, argv: Sequence[str], *, user: str = "agent") -> list[str]:
    """Build a native argv vector for executing a guest command."""
    command = ["sbx", "exec", "--no-progress"]
    if user == "root":
        command.extend(["-u", "root"])
    elif user != "agent":
        raise ConfigError(f"unsupported guest user: {user}")
    command.extend([sandbox, "--", *argv])
    return command


def probe_guest(runner: Runner, sandbox: str) -> GuestInfo:
    """Probe guest identity, OS, architecture and common tools."""
    result = runner.run(guest_argv(sandbox, ["/bin/sh", "-c", _PROBE_SCRIPT]))
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    if "USER" not in values or "ARCH" not in values:
        raise CapabilityError(f"could not probe guest {sandbox}: {redact_text(result.stdout)}")
    return GuestInfo(
        user=values.get("USER", ""),
        uid=values.get("UID", ""),
        home=values.get("HOME", ""),
        cwd=values.get("PWD", ""),
        arch=values.get("ARCH", ""),
        os_id=values.get("OS_ID", ""),
        os_version=values.get("OS_VERSION", ""),
        os_pretty=values.get("OS_PRETTY", ""),
        tools={
            "python3": values.get("PYTHON", ""),
            "go": values.get("GO", ""),
            "docker": values.get("DOCKER", ""),
            "vim": values.get("VIM", ""),
            "git": values.get("GIT", ""),
        },
    )


def validate_guest_platform(info: GuestInfo) -> None:
    """Reject unsupported guest OS, user or architecture."""
    if not info.is_debian:
        raise SecurityBlock(
            f"guest OS is {info.os_id!r}; this release supports the Debian-based sbx image only"
        )
    if info.user != "agent":
        raise SecurityBlock(f"guest agent user is {info.user!r}, expected 'agent'")
    if not info.is_arm64 and info.arch not in {"x86_64", "amd64"}:
        raise SecurityBlock(f"unsupported guest architecture: {info.arch!r}")


@dataclass
class BootstrapPlan:
    """Read-only plan for guest package, recipe and check execution."""

    sandbox: str
    guest: GuestInfo
    packages: list[str]
    checks: list[TemplateCheckSpec]
    recipes: list[TemplateRecipeSpec]
    commands: list[list[str]] = field(default_factory=list)


def plan_bootstrap(
    runner: Runner,
    sandbox: str,
    template: TemplateChain,
) -> BootstrapPlan:
    """Build the guest bootstrap plan without mutating the guest."""
    guest = probe_guest(runner, sandbox)
    validate_guest_platform(guest)
    plan = BootstrapPlan(
        sandbox=sandbox,
        guest=guest,
        packages=list(template.packages),
        checks=list(template.checks),
        recipes=list(template.recipes),
    )
    if template.packages:
        plan.commands.append(
            guest_argv(
                sandbox,
                [
                    "apt-get",
                    "update",
                ],
                user="root",
            )
        )
        plan.commands.append(
            guest_argv(
                sandbox,
                [
                    "apt-get",
                    "install",
                    "-y",
                    "--no-install-recommends",
                    *template.packages,
                ],
                user="root",
            )
        )
    for recipe in template.recipes:
        plan.commands.append(guest_argv(sandbox, recipe.argv, user=recipe.user))
    return plan


def format_bootstrap_plan(plan: BootstrapPlan) -> str:
    """Render a human-readable guest bootstrap plan."""
    lines = [
        f"Guest bootstrap plan for {plan.sandbox}:",
        f"  OS: {plan.guest.os_pretty} ({plan.guest.os_id} "
        f"{plan.guest.os_version}, {plan.guest.arch})",
        f"  User: {plan.guest.user} ({plan.guest.uid}), home {plan.guest.home}",
    ]
    if plan.packages:
        lines.append("  Packages: " + ", ".join(plan.packages))
    if plan.checks:
        lines.append("  Checks:")
        lines.extend("    " + " ".join(check.argv) for check in plan.checks)
    if plan.recipes:
        lines.append("  Reviewed guest recipes:")
        lines.extend(f"    [{recipe.user}] " + " ".join(recipe.argv) for recipe in plan.recipes)
    if plan.commands:
        lines.append("  Native commands:")
        lines.extend("    " + display_argv(command) for command in plan.commands)
    return "\n".join(lines)


@dataclass
class BootstrapResult:
    """Observed guest checks after a completed bootstrap."""

    guest: GuestInfo
    checks: list[dict[str, str]] = field(default_factory=list)


def bootstrap_guest(
    runner: Runner,
    sandbox: str,
    template: TemplateChain,
    *,
    confirmed: bool,
) -> BootstrapResult:
    """Install packages, run reviewed recipes and execute guest checks."""
    if not confirmed:
        raise SecurityBlock("explicit confirmation is required before guest bootstrap")
    logger.info(
        "bootstrapping guest: sandbox=%s packages=%d checks=%d",
        sandbox,
        len(template.packages),
        len(template.checks),
    )
    plan = plan_bootstrap(runner, sandbox, template)
    for command in plan.commands:
        runner.run(command)
    result = BootstrapResult(guest=plan.guest)
    for check in template.checks:
        command = guest_argv(sandbox, check.argv)
        completed = runner.run(command)
        output = redact_text((completed.stdout or completed.stderr).strip())
        result.checks.append({"argv": " ".join(check.argv), "output": output[:500]})
    logger.info("guest bootstrap completed: sandbox=%s checks=%d", sandbox, len(result.checks))
    return result


def diagnose_vim(runner: Runner, sandbox: str) -> dict[str, str]:
    """Collect read-only Vim, PATH and alternatives diagnostics."""
    commands = {
        "command": "command -v vim || true",
        "dpkg": "dpkg -L vim 2>/dev/null | head -40 || true",
        "binaries": (
            "ls -l /usr/bin/vim.basic /usr/bin/vim /etc/alternatives/vim 2>/dev/null || true"
        ),
        "alternatives": "update-alternatives --display vim 2>/dev/null || true",
        "path": "printf '%s\\n' \"$PATH\"",
    }
    report: dict[str, str] = {}
    for name, script in commands.items():
        completed = runner.run(guest_argv(sandbox, ["/bin/sh", "-c", script]), check=False)
        report[name] = redact_text((completed.stdout or completed.stderr).strip())
    return report


@dataclass(frozen=True)
class GuestCommandResult:
    """Result of a native guest command execution."""

    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


def run_guest(
    runner: Runner,
    sandbox: str,
    argv: Sequence[str],
    *,
    user: str = "agent",
) -> GuestCommandResult:
    """Run one argv command in the guest as the requested user."""
    command = guest_argv(sandbox, argv, user=user)
    result = runner.run(command, check=False)
    return GuestCommandResult(
        argv=tuple(command),
        returncode=result.returncode,
        stdout=result.stdout,
        stderr=result.stderr,
    )
