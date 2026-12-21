"""Pure guest template models, chain resolution and bootstrap plan rules.

Safety note: platform validation rejects non-Debian images, unexpected agent
users and unsupported architectures before any privileged bootstrap command is
planned. Native command execution lives in the guest adapter.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from sandboxspec.domain.catalog import (
    TemplateCheckSpec,
    TemplateRecipeSpec,
    TemplateSpec,
)
from sandboxspec.domain.errors import ConfigError, SecurityBlock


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


class TemplateCatalog(Protocol):
    """Template lookup needed to resolve an extends chain."""

    def template(self, reference: str, project_root: str | Path | None = None) -> TemplateSpec:
        """Load and validate a typed guest template by name or reference."""


def _unique_checks(checks: Sequence[TemplateCheckSpec]) -> list[TemplateCheckSpec]:
    seen: set[tuple[str, ...]] = set()
    unique: list[TemplateCheckSpec] = []
    for check in checks:
        if check.argv not in seen:
            seen.add(check.argv)
            unique.append(check)
    return unique


def _unique_recipes(recipes: Sequence[TemplateRecipeSpec]) -> list[TemplateRecipeSpec]:
    seen: set[tuple[str, ...]] = set()
    unique: list[TemplateRecipeSpec] = []
    for recipe in recipes:
        if recipe.argv not in seen:
            seen.add(recipe.argv)
            unique.append(recipe)
    return unique


def _dedup_chain(chain: TemplateChain) -> TemplateChain:
    chain.packages = list(dict.fromkeys(chain.packages))
    chain.checks = _unique_checks(chain.checks)
    chain.recipes = _unique_recipes(chain.recipes)
    chain.recommended_profiles = list(dict.fromkeys(chain.recommended_profiles))
    return chain


def load_template_chain(
    catalog: TemplateCatalog,
    name: str,
    project_root: str | Path | None = None,
    stack: tuple[str, ...] = (),
) -> TemplateChain:
    """Resolve a template and its extends chain deterministically."""
    if name in stack:
        raise ConfigError(f"template extends cycle: {' -> '.join([*stack, name])}")
    template = catalog.template(name, project_root=project_root)
    chain = TemplateChain(name=name)
    for parent in template.extends:
        parent_chain = load_template_chain(catalog, parent, project_root, (*stack, name))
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
    return _dedup_chain(chain)


def guest_argv(sandbox: str, argv: Sequence[str], *, user: str = "agent") -> list[str]:
    """Build a native argv vector for executing a guest command."""
    command = ["sbx", "exec", "--no-progress"]
    if user == "root":
        command.extend(["-u", "root"])
    elif user != "agent":
        raise ConfigError(f"unsupported guest user: {user}")
    command.extend([sandbox, "--", *argv])
    return command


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


@dataclass
class BootstrapResult:
    """Observed guest checks after a completed bootstrap."""

    guest: GuestInfo
    checks: list[dict[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class GuestCommandResult:
    """Result of a native guest command execution."""

    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


def build_bootstrap_plan(
    sandbox: str,
    guest: GuestInfo,
    template: TemplateChain,
) -> BootstrapPlan:
    """Build the guest bootstrap plan from a validated guest and template."""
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
