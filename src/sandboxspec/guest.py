"""Compatibility shim for legacy guest template and bootstrap helpers.

Pure template/boot models and rules live in :mod:`sandboxspec.domain.templates`,
native guest commands live in :mod:`sandboxspec.adapters.sbx_guest`, bootstrap
orchestration lives in :mod:`sandboxspec.services.guest_bootstrap` and plan
formatting lives in :mod:`sandboxspec.entrypoints.presentation`.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from sandboxspec import config
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.sbx_guest import _PROBE_SCRIPT, SbxGuestGateway
from sandboxspec.domain.errors import SecurityBlock
from sandboxspec.domain.templates import (
    BootstrapPlan,
    BootstrapResult,
    GuestCommandResult,
    GuestInfo,
    TemplateChain,
    guest_argv,
    load_template_chain,
    validate_guest_platform,
)
from sandboxspec.entrypoints.presentation import format_bootstrap_plan
from sandboxspec.services.guest_bootstrap import GuestBootstrapService


def _load_chain(
    repository: CatalogRepository,
    name: str,
    project_root: Path | None = None,
    stack: tuple[str, ...] = (),
) -> TemplateChain:
    return load_template_chain(repository, name, project_root, stack)


def resolve_template(
    repo_root: str | Path,
    name: str,
    *,
    project_root: str | Path | None = None,
) -> TemplateChain:
    """Resolve a template and its extends chain deterministically."""
    root = Path(repo_root)
    repository = CatalogRepository(root, settings=config.current_settings())
    return load_template_chain(
        repository,
        name,
        None if project_root is None else Path(project_root),
    )


def probe_guest(runner: Runner, sandbox: str) -> GuestInfo:
    """Probe guest identity, OS, architecture and common tools."""
    return SbxGuestGateway(runner).probe(sandbox)


def plan_bootstrap(
    runner: Runner,
    sandbox: str,
    template: TemplateChain,
) -> BootstrapPlan:
    """Build the guest bootstrap plan without mutating the guest."""
    return GuestBootstrapService(SbxGuestGateway(runner)).plan_bootstrap(sandbox, template)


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
    return GuestBootstrapService(SbxGuestGateway(runner)).bootstrap_guest(sandbox, template)


def diagnose_vim(runner: Runner, sandbox: str) -> dict[str, str]:
    """Collect read-only Vim, PATH and alternatives diagnostics."""
    return SbxGuestGateway(runner).diagnose_vim(sandbox)


def run_guest(
    runner: Runner,
    sandbox: str,
    argv: Sequence[str],
    *,
    user: str = "agent",
) -> GuestCommandResult:
    """Run one argv command in the guest as the requested user."""
    return SbxGuestGateway(runner).run(sandbox, argv, user=user)


__all__ = [
    "_PROBE_SCRIPT",
    "BootstrapPlan",
    "BootstrapResult",
    "GuestCommandResult",
    "GuestInfo",
    "TemplateChain",
    "_load_chain",
    "bootstrap_guest",
    "diagnose_vim",
    "format_bootstrap_plan",
    "guest_argv",
    "plan_bootstrap",
    "probe_guest",
    "resolve_template",
    "run_guest",
    "validate_guest_platform",
]
