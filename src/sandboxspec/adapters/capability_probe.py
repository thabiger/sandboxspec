"""Allowlisted read-only native capability probing adapter.

Safety note: the adapter executes only the caller-supplied argv vector in
return mode and with a 60-second timeout; timeout failures propagate unchanged.
"""

from __future__ import annotations

from collections.abc import Sequence

from sandboxspec.domain.operations import CommandFailureMode, CommandOptions
from sandboxspec.services.ports import (
    CapabilityProbeGateway,
    CommandResultView,
    CommandRunner,
)


class CapabilityProbe(CapabilityProbeGateway):
    """Run allowlisted discovery probes through a trusted argv command runner."""

    def __init__(self, runner: CommandRunner) -> None:
        """Bind the probe adapter to a trusted command runner."""
        self._runner = runner

    def run(self, argv: Sequence[str]) -> CommandResultView:
        """Execute one allowlisted probe command and return its result unraised.

        Uses a 60-second timeout and return failure mode so callers inspect
        non-zero exit status themselves; timeout failures propagate unchanged.
        """
        return self._runner.run(
            list(argv),
            options=CommandOptions(
                timeout=60,
                failure_mode=CommandFailureMode.RETURN,
            ),
        )
