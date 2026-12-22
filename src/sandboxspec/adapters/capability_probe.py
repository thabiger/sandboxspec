"""Allowlisted read-only native capability probing adapter.

Safety note: the adapter executes only the caller-supplied argv vector with
``check=False`` and a 60-second timeout; timeout failures propagate unchanged.
"""

from __future__ import annotations

from collections.abc import Sequence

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
        """Execute one allowlisted probe command with a 60-second timeout."""
        return self._runner.run(list(argv), check=False, timeout=60)
