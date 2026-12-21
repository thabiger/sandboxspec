"""Guest bootstrap planning and execution use case.

Safety note: platform validation runs after the read-only guest probe and
before any native bootstrap command is planned or executed; confirmation
remains an entry-point concern.
"""

from __future__ import annotations

import logging

from sandboxspec.domain.templates import (
    BootstrapPlan,
    BootstrapResult,
    TemplateChain,
    build_bootstrap_plan,
    validate_guest_platform,
)
from sandboxspec.services.ports import GuestGateway

logger = logging.getLogger(__name__)


class GuestBootstrapService:
    """Plan and execute reviewed guest bootstrap commands through a gateway."""

    def __init__(self, gateway: GuestGateway) -> None:
        """Bind the use case to a native guest command gateway."""
        self._gateway = gateway

    def plan_bootstrap(self, sandbox: str, template: TemplateChain) -> BootstrapPlan:
        """Probe and validate the guest, then build the bootstrap plan."""
        guest = self._gateway.probe(sandbox)
        validate_guest_platform(guest)
        return build_bootstrap_plan(sandbox, guest, template)

    def bootstrap_guest(self, sandbox: str, template: TemplateChain) -> BootstrapResult:
        """Install packages, run reviewed recipes and execute guest checks."""
        logger.info(
            "bootstrapping guest: sandbox=%s packages=%d checks=%d",
            sandbox,
            len(template.packages),
            len(template.checks),
        )
        plan = self.plan_bootstrap(sandbox, template)
        result = self._gateway.run_bootstrap(sandbox, plan)
        logger.info(
            "guest bootstrap completed: sandbox=%s checks=%d",
            sandbox,
            len(result.checks),
        )
        return result
